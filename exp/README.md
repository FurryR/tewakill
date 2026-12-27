# exp

CVE-2022-2588 exploit, root daemon and embedded dropbear.

- Chain and spray: `../docs/EXPLOIT.md`
- dropbear details: `../docs/DROPBEAR.md`
- Build: `../docs/BUILD.md`

```sh
./build-dropbear.sh   # optional: rebuild the embedded dropbear
make                  # build + UPX-pack exp
make UPX=true         # unpacked debug build
```

`/tmp/su` (or any path) behaves as root `su`.  Put it on tmpfs for a
one-shot run, not on the 2 MB jffs2 `/data` (only the `/data/su` symlink and
the dropbear host key `/data/dropbear_ed25519_host_key` live there):

```sh
/tmp/su
/tmp/su -c 'id'
```

The daemon also starts dropbear on port 22.  Root password is read from
`/data/psi` (`<UserPassword>`, base64), fallback `<FtpPassword>`, then
`EXP_ROOT_PW`, then `useradmin`.  `su --config-pw` prints it.
