# 8080 vendor httpd command injection

Status: **authenticated root RCE** on the vendor `ty_httpd` / `smd`
service.  The login session is keyed by client IP; without it, the JSON
handler redirects to `login.html`.  Verified live on a TEWA-708G.

## Request

```http
GET /createNewFolder.json?sessionKey=1&directoryname=/tmp;echo PWNED>/tmp/poc;
```

The handler runs as host root.  First log in with `useradmin` / the device
admin password:

```text
POST /login.cgi  username=useradmin&password=<P>
GET  /main.html
```

After that, `sessionKey` is not validated at all: `1`, `999999`, an empty
value, or omitting the parameter entirely all execute.  It is not the auth
token; the login session is keyed by the client IP.

## Sink

```text
/createNewFolder.json
 -> cgiJson_createNewFolder
 -> doSystemCmd("mkdir %s")
 -> system()
```

`directoryname` is concatenated into `mkdir %s` without quoting. The `;`
closes `mkdir` and runs the rest as root. The HTTP response is
`{"status":"success"}`.

## Related paths

The same `doSystemCmd` dispatcher is used by other storage/file handlers:

```text
createNewFolder
rename
copyFile / copyDirectory
moveFile / moveDirectory
deleteFile / deleteDirectory
formatUDisk
popDisk
changeDeviceLabel
```

They share the unquoted `mkdir %s`, `rm %s`, `cp %s %s`, `umount %s`
command templates. After the 8080 login session is established, treat all
of them as reachable command sinks.

## Auth

After the `login.cgi` session is established for the client IP,
`/getDiskSize.json`, `/getGatewaySummary.json`, `/getDisksListStatus.json`
and other `.json` handlers accept `sessionKey=1`. The vendor `.cmd` pages
have a separate, similarly weak session check.

## Impact

- 8080 is the host `smd`/`httpd`, not the SAF container.
- Command execution is host root, equivalent to SSH root.
- Reachable from LAN; requires a `useradmin` login to establish the
  IP-bound session first.

## Use in tewakill

`tewakill install/uninstall` prompts for the admin password first, uses it
to log in to 8080, then tries the vendor RCE.  Only if that fails does it
fall back to LuCI and finally telnet:

```text
password -> 8080 login/RCE -> LuCI admin RCE -> telnet
```

The installer uses `install-host.sh` (host root, writes
`/opt/upt/apps/apps/...`) instead of the container-side `install.sh`.

## Fix

- Do not build shell commands from HTTP values.
- Use `execve`/`posix_spawn` with an argument vector.
- Validate paths against allowed mount points.
- Enforce a real server-side session key, not parameter presence.
- Disable or firewall the vendor 8080 listener.
