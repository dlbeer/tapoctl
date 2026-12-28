#!/usr/bin/env python3
"""tapoctl: control Tapo smart plugs on the local network.

Needs only the Python standard library. Devices are found by UDP broadcast
(TP-Link discovery protocol, port 20002) and controlled locally using the
KLAP protocol of current Tapo firmware.

This is free and unencumbered software released into the public domain.
"""

import argparse
import base64
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
import random
import socket
import stat
import struct
import sys
import time
import uuid
import zlib

# Replaced at build time by the Makefile.
VERSION = "unknown (not built with make)"


class TapoError(Exception):
    pass


class AuthError(TapoError):
    pass


# ---------------------------------------------------------------------------
# AES-128-CBC with PKCS#7 padding.
#
# The Python standard library has no block cipher, and we want tapoctl to run
# with nothing but the system interpreter. Messages exchanged with Tapo
# devices are tiny, so speed is not a concern.

def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    sbox = [0] * 256
    for x in range(256):
        # Multiplicative inverse in GF(2^8) (0 maps to 0).
        inv = 0
        if x:
            for y in range(1, 256):
                if _gmul(x, y) == 1:
                    inv = y
                    break
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox[x] = s ^ 0x63
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_MUL = {n: [_gmul(x, n) for x in range(256)] for n in (2, 3, 9, 11, 13, 14)}


def _aes_expand_key(key):
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = list(key)
    rcon = 1
    for i in range(4, 44):
        t = w[(i - 1) * 4:i * 4]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            rcon = _xtime(rcon)
        w.extend(w[(i - 4) * 4 + j] ^ t[j] for j in range(4))
    return [w[r * 16:(r + 1) * 16] for r in range(11)]


def _xor(s, k):
    return [a ^ b for a, b in zip(s, k)]


def _shift_rows(s):
    return [s[(r + 4 * ((c + r) % 4))] for c in range(4) for r in range(4)]


def _inv_shift_rows(s):
    return [s[(r + 4 * ((c - r) % 4))] for c in range(4) for r in range(4)]


def _mix_columns(s):
    m2, m3 = _MUL[2], _MUL[3]
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out += [
            m2[a[0]] ^ m3[a[1]] ^ a[2] ^ a[3],
            a[0] ^ m2[a[1]] ^ m3[a[2]] ^ a[3],
            a[0] ^ a[1] ^ m2[a[2]] ^ m3[a[3]],
            m3[a[0]] ^ a[1] ^ a[2] ^ m2[a[3]],
        ]
    return out


def _inv_mix_columns(s):
    e, b, d, n = _MUL[14], _MUL[11], _MUL[13], _MUL[9]
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out += [
            e[a[0]] ^ b[a[1]] ^ d[a[2]] ^ n[a[3]],
            n[a[0]] ^ e[a[1]] ^ b[a[2]] ^ d[a[3]],
            d[a[0]] ^ n[a[1]] ^ e[a[2]] ^ b[a[3]],
            b[a[0]] ^ d[a[1]] ^ n[a[2]] ^ e[a[3]],
        ]
    return out


def _aes_encrypt_block(rk, block):
    s = _xor(block, rk[0])
    for r in range(1, 10):
        s = _mix_columns(_shift_rows([_SBOX[x] for x in s]))
        s = _xor(s, rk[r])
    s = _shift_rows([_SBOX[x] for x in s])
    return _xor(s, rk[10])


def _aes_decrypt_block(rk, block):
    s = _xor(block, rk[10])
    for r in range(9, 0, -1):
        s = [_INV_SBOX[x] for x in _inv_shift_rows(s)]
        s = _inv_mix_columns(_xor(s, rk[r]))
    s = [_INV_SBOX[x] for x in _inv_shift_rows(s)]
    return _xor(s, rk[0])


def aes_cbc_encrypt(key, iv, data):
    """Encrypt with AES-128-CBC, applying PKCS#7 padding."""
    rk = _aes_expand_key(key)
    pad = 16 - len(data) % 16
    data = bytes(data) + bytes([pad]) * pad
    prev = list(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        prev = _aes_encrypt_block(rk, _xor(data[i:i + 16], prev))
        out += bytes(prev)
    return bytes(out)


def aes_cbc_decrypt(key, iv, data):
    """Decrypt AES-128-CBC and strip PKCS#7 padding."""
    if len(data) % 16 or not data:
        raise ValueError("ciphertext length is not a multiple of 16")
    rk = _aes_expand_key(key)
    prev = list(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        block = list(data[i:i + 16])
        out += bytes(_xor(_aes_decrypt_block(rk, block), prev))
        prev = block
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return bytes(out[:-pad])


# ---------------------------------------------------------------------------
# KLAP local protocol used by current Tapo plug firmware (P100/P110/P110M...).
#
# Handshake:
#   1. POST /app/handshake1 <local_seed>        -> <remote_seed><server_hash>
#   2. POST /app/handshake2 <client_hash>        (with TP_SESSIONID cookie)
# Then each request is AES-128-CBC encrypted with keys derived from the seeds
# and a hash of the account credentials, and POSTed to /app/request?seq=N.

def _sha256(b):
    return hashlib.sha256(b).digest()


def _sha1(b):
    return hashlib.sha1(b).digest()


def _md5(b):
    return hashlib.md5(b).digest()


class _KlapSession:
    def __init__(self, local_seed, remote_seed, auth_hash):
        h = local_seed + remote_seed + auth_hash
        self.key = _sha256(b"lsk" + h)[:16]
        full_iv = _sha256(b"iv" + h)
        self.iv = full_iv[:12]
        self.seq = int.from_bytes(full_iv[-4:], "big", signed=True)
        self.sig = _sha256(b"ldk" + h)[:28]

    def _seq_bytes(self):
        return self.seq.to_bytes(4, "big", signed=True)

    def encrypt(self, msg):
        self.seq += 1
        if self.seq > 0x7FFFFFFF:
            self.seq = -0x80000000
        ct = aes_cbc_encrypt(self.key, self.iv + self._seq_bytes(), msg)
        return _sha256(self.sig + self._seq_bytes() + ct) + ct

    def decrypt(self, msg):
        return aes_cbc_decrypt(self.key, self.iv + self._seq_bytes(), msg[32:])


class Device:
    """A connection to a single Tapo device over KLAP."""

    def __init__(self, host, username, password, timeout=5.0, port=80):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.username = username.encode()
        self.password = password.encode()
        self.cookie = None
        self.session = None
        self.terminal_uuid = str(uuid.uuid4())

    def _post(self, path, body):
        conn = http.client.HTTPConnection(self.host, self.port,
                                          timeout=self.timeout)
        try:
            headers = {"Content-Type": "application/octet-stream"}
            if self.cookie:
                headers["Cookie"] = self.cookie
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            for k, v in resp.getheaders():
                if k.lower() == "set-cookie" and v.startswith("TP_SESSIONID="):
                    self.cookie = v.split(";", 1)[0]
            return resp.status, data
        finally:
            conn.close()

    def handshake(self):
        local_seed = os.urandom(16)
        status, data = self._post("/app/handshake1", local_seed)
        if status != 200 or len(data) < 48:
            raise TapoError("%s: handshake1 failed (HTTP %d); device may not "
                            "support the KLAP protocol" % (self.host, status))
        remote_seed, server_hash = data[:16], data[16:48]

        # KLAP v2 (current firmware), then v1 (older firmware).
        v2 = _sha256(_sha1(self.username) + _sha1(self.password))
        v1 = _md5(_md5(self.username) + _md5(self.password))
        if _sha256(local_seed + remote_seed + v2) == server_hash:
            auth_hash = v2
            client_hash = _sha256(remote_seed + local_seed + v2)
        elif _sha256(local_seed + v1) == server_hash:
            auth_hash = v1
            client_hash = _sha256(remote_seed + v1)
        else:
            raise AuthError("%s: credentials rejected by device" % self.host)

        status, _ = self._post("/app/handshake2", client_hash)
        if status != 200:
            raise TapoError("%s: handshake2 failed (HTTP %d)" %
                            (self.host, status))
        self.session = _KlapSession(local_seed, remote_seed, auth_hash)

    def request(self, method, params=None):
        if self.session is None:
            self.handshake()
        msg = {
            "method": method,
            "request_time_milli": int(time.time() * 1000),
            "terminal_uuid": self.terminal_uuid,
        }
        if params is not None:
            msg["params"] = params
        payload = self.session.encrypt(json.dumps(msg).encode())
        status, data = self._post("/app/request?seq=%d" % self.session.seq,
                                  payload)
        if status != 200:
            self.session = None
            raise TapoError("%s: request failed (HTTP %d)" % (self.host, status))
        try:
            resp = json.loads(self.session.decrypt(data))
        except ValueError as e:
            raise TapoError("%s: bad response: %s" % (self.host, e))
        code = resp.get("error_code", -1)
        if code != 0:
            raise TapoError("%s: %s returned error %d" %
                            (self.host, method, code))
        return resp.get("result")

    def get_info(self):
        return self.request("get_device_info")

    def set_power(self, on):
        self.request("set_device_info", {"device_on": bool(on)})


# ---------------------------------------------------------------------------
# Local network discovery (TP-Link "TDP" on UDP port 20002).
#
# The probe carries an RSA public key, which the device may use to encrypt
# parts of its reply. We only need the plaintext fields (IP, MAC, model), so
# the key is generated just to make a well-formed probe and then discarded.

DISCOVERY_PORT = 20002


def _is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(random.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits, e):
    while True:
        n = int.from_bytes(os.urandom(bits // 8), "big")
        n |= (3 << (bits - 2)) | 1
        if (n - 1) % e and _is_probable_prime(n):
            return n


def _der(tag, body):
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + length + body


def _der_int(v):
    return _der(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def _public_key_pem(bits=1024):
    e = 65537
    n = _random_prime(bits // 2, e) * _random_prime(bits // 2, e)
    rsa_key = _der(0x30, _der_int(n) + _der_int(e))
    alg = _der(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    spki = _der(0x30, alg + _der(0x03, b"\x00" + rsa_key))
    b64 = base64.b64encode(spki).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) +
            "\n-----END PUBLIC KEY-----\n")


def _discovery_probe():
    payload = json.dumps({"params": {"rsa_key": _public_key_pem()}},
                         separators=(",", ":")).encode()
    header = struct.pack(">BBHHBBII", 2, 0, 1, len(payload), 17, 0,
                         random.getrandbits(32), 0x5A6B7C8D)
    pkt = bytearray(header + payload)
    pkt[12:16] = struct.pack(">I", zlib.crc32(pkt) & 0xFFFFFFFF)
    return bytes(pkt)


def _broadcast_addrs():
    addrs = {"255.255.255.255"}
    if sys.platform.startswith("linux"):
        try:
            import fcntl
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for _, name in socket.if_nameindex():
                    try:
                        r = fcntl.ioctl(s.fileno(), 0x8919,  # SIOCGIFBRDADDR
                                        struct.pack("256s", name.encode()))
                        a = socket.inet_ntoa(r[20:24])
                        if a != "0.0.0.0":
                            addrs.add(a)
                    except OSError:
                        pass
            finally:
                s.close()
        except (ImportError, OSError):
            pass
    return sorted(addrs)


def discover(targets=None, timeout=3.0):
    """Probe the network and return {ip: info_dict} for responding devices.

    targets: extra addresses (unicast or broadcast) to probe in addition to
    the local broadcast addresses.
    """
    pkt = _discovery_probe()
    dests = _broadcast_addrs() + list(targets or [])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    found = {}
    try:
        sock.bind(("", 0))
        for attempt in range(3):
            for d in dests:
                try:
                    sock.sendto(pkt, (d, DISCOVERY_PORT))
                except OSError:
                    pass
            end = time.monotonic() + timeout / 3
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(left)
                try:
                    data, (ip, _) = sock.recvfrom(4096)
                except socket.timeout:
                    break
                try:
                    info = json.loads(data[16:]).get("result") or {}
                except ValueError:
                    continue
                info.setdefault("ip", ip)
                found[ip] = info
    finally:
        sock.close()
    return found


# ---------------------------------------------------------------------------
# Persistent state in ~/.tapoctl (JSON, mode 0600).

def default_config_path():
    return os.path.join(os.path.expanduser("~"), ".tapoctl")


class Config:
    def __init__(self, path):
        self.path = path
        self.username = None
        self.password = None
        self.devices = []

    @classmethod
    def load(cls, path):
        cfg = cls(path)
        try:
            with open(path) as f:
                st = os.fstat(f.fileno())
                data = json.load(f)
        except FileNotFoundError:
            return cfg
        except ValueError as e:
            raise SystemExit("tapoctl: %s: invalid config: %s" % (path, e))
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print("tapoctl: warning: %s is accessible by other users "
                  "(should be mode 0600)" % path, file=sys.stderr)
        cfg.username = data.get("username")
        cfg.password = data.get("password")
        cfg.devices = data.get("devices", [])
        return cfg

    def save(self):
        data = {
            "username": self.username,
            "password": self.password,
            "devices": self.devices,
        }
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def require_login(self):
        if not self.username or self.password is None:
            raise SystemExit("tapoctl: no credentials stored in %s; run "
                             "'tapoctl login <username>' first" % self.path)


# ---------------------------------------------------------------------------
# Command-line interface.

def _decode_name(s):
    try:
        return base64.b64decode(s, validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return s


def scan(cfg, targets):
    """Discover devices and query each one for its name.

    Returns (devices, auth_ok, auth_failed).
    """
    found = discover(targets)
    devices, ok, failed = [], 0, 0
    for ip in sorted(found, key=ipaddress.ip_address):
        info = found[ip]
        if info.get("mgt_encrypt_schm", {}).get("encrypt_type") != "KLAP":
            print("tapoctl: %s (%s): unsupported protocol, skipping" %
                  (ip, info.get("device_model", "?")), file=sys.stderr)
            continue
        entry = {
            "name": None,
            "ip": ip,
            "mac": info.get("mac"),
            "model": info.get("device_model"),
            "type": info.get("device_type"),
            "device_id": info.get("device_id"),
        }
        try:
            di = Device(ip, cfg.username, cfg.password).get_info()
            entry["name"] = _decode_name(di.get("nickname", ""))
            entry["model"] = di.get("model", entry["model"])
            ok += 1
        except AuthError as e:
            print("tapoctl: %s" % e, file=sys.stderr)
            failed += 1
            continue
        except (TapoError, OSError) as e:
            print("tapoctl: %s: %s" % (ip, e), file=sys.stderr)
            continue
        devices.append(entry)
    return devices, ok, failed


def cmd_login(cfg, args):
    password = getpass.getpass("Password for %s: " % args.username)
    cfg.username = args.username
    cfg.password = password
    print("Searching for devices...")
    devices, ok, failed = scan(cfg, args.address)
    if failed and not ok:
        raise SystemExit("tapoctl: credentials rejected; nothing saved")
    if not ok:
        print("tapoctl: warning: no devices found, so credentials could not "
              "be verified", file=sys.stderr)
    cfg.devices = devices
    cfg.save()
    print("Saved credentials and %d device(s) to %s" %
          (len(devices), cfg.path))
    _print_devices(cfg)


def cmd_sync(cfg, args):
    cfg.require_login()
    devices, ok, failed = scan(cfg, args.address)
    if failed and not ok:
        raise SystemExit("tapoctl: credentials rejected; device list "
                         "not updated")
    cfg.devices = devices
    cfg.save()
    print("Found %d device(s)" % len(devices))
    _print_devices(cfg)


def _print_devices(cfg):
    if not cfg.devices:
        print("No devices.")
        return
    rows = [(d.get("name") or "", d.get("ip") or "", d.get("model") or "",
             d.get("mac") or "") for d in cfg.devices]
    hdr = ("NAME", "IP", "MODEL", "MAC")
    w = [max(len(r[i]) for r in rows + [hdr]) for i in range(4)]
    for r in [hdr] + rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def cmd_list(cfg, args):
    print("Account: %s" % (cfg.username or "(not logged in)"))
    print()
    _print_devices(cfg)


def resolve(cfg, spec):
    """Map a device name or IP to (ip, config entry or None)."""
    try:
        ipaddress.ip_address(spec)
        for d in cfg.devices:
            if d.get("ip") == spec:
                return spec, d
        return spec, None
    except ValueError:
        pass
    matches = [d for d in cfg.devices if d.get("name") == spec]
    if not matches:
        matches = [d for d in cfg.devices
                   if (d.get("name") or "").lower() == spec.lower()]
    if len(matches) > 1:
        raise SystemExit("tapoctl: device name '%s' is ambiguous; use an "
                         "IP address" % spec)
    if not matches:
        raise SystemExit("tapoctl: unknown device '%s' (try 'tapoctl sync' "
                         "or 'tapoctl list')" % spec)
    return matches[0]["ip"], matches[0]


def _with_device(cfg, spec, fn):
    """Run fn(Device). If a named device can't be reached, rediscover it
    (its DHCP address may have changed) and retry once."""
    cfg.require_login()
    ip, entry = resolve(cfg, spec)
    try:
        return fn(Device(ip, cfg.username, cfg.password)), entry
    except OSError as e:
        if entry is None or not entry.get("mac"):
            raise SystemExit("tapoctl: %s: %s" % (ip, e))
        print("tapoctl: %s unreachable at %s; searching..." %
              (spec, ip), file=sys.stderr)
        for new_ip, info in discover().items():
            if info.get("mac") == entry["mac"]:
                break
        else:
            raise SystemExit("tapoctl: %s: %s (not found on network)" %
                             (spec, e))
        entry["ip"] = new_ip
        cfg.save()
        try:
            return fn(Device(new_ip, cfg.username, cfg.password)), entry
        except OSError as e:
            raise SystemExit("tapoctl: %s: %s" % (new_ip, e))
    except TapoError as e:
        raise SystemExit("tapoctl: %s" % e)


def _label(spec, entry):
    if entry and entry.get("name") and entry["name"] != spec:
        return "%s (%s)" % (spec, entry["name"])
    if entry and entry.get("ip") and entry["ip"] != spec:
        return "%s (%s)" % (spec, entry["ip"])
    return spec


def cmd_power(cfg, args):
    on = args.command == "on"
    _, entry = _with_device(cfg, args.device, lambda d: d.set_power(on))
    print("%s: %s" % (_label(args.device, entry), "on" if on else "off"))


def cmd_status(cfg, args):
    info, entry = _with_device(cfg, args.device, lambda d: d.get_info())
    print("%s: %s" % (_label(args.device, entry),
                      "on" if info.get("device_on") else "off"))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="tapoctl", description="Control Tapo smart plugs on the "
        "local network.")
    p.add_argument("--version", action="version",
                   version="tapoctl " + VERSION)
    p.add_argument("-c", metavar="FILE", dest="config",
                   default=default_config_path(),
                   help="config file (default: ~/.tapoctl)")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    addr_help = ("extra address(es) to probe, e.g. a remote subnet's "
                 "broadcast address or a device IP")
    s = sub.add_parser("login", help="store credentials and find devices")
    s.add_argument("username", help="Tapo account e-mail address")
    s.add_argument("address", nargs="*", help=addr_help)
    s.set_defaults(fn=cmd_login)

    s = sub.add_parser("sync", help="refresh the list of devices")
    s.add_argument("address", nargs="*", help=addr_help)
    s.set_defaults(fn=cmd_sync)

    s = sub.add_parser("list", help="show account and saved devices")
    s.set_defaults(fn=cmd_list)

    for name, h in (("on", "switch a device on"),
                    ("off", "switch a device off"),
                    ("status", "show whether a device is on or off")):
        s = sub.add_parser(name, help=h)
        s.add_argument("device", help="device name or IP address")
        s.set_defaults(fn=cmd_status if name == "status" else cmd_power)

    args = p.parse_args(argv)
    cfg = Config.load(args.config)
    try:
        args.fn(cfg, args)
    except KeyboardInterrupt:
        raise SystemExit(130)


if __name__ == "__main__":
    main()
