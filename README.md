# ldap2bofhound

Convert OpenLDAP `ldapsearch` LDIF output into `pyldapsearch` flat-text output
so it can be ingested by `bofhound`.

## Why

`ldapsearch` is typically much faster than Python-based LDAP dump tooling on
very large domains. This converter lets you keep `ldapsearch` speed while still
feeding `bofhound` with `pyldapsearch`-compatible logs.

## Quick Start

1. Dump the domain partition:

```bash
ldapsearch -LLL -o ldif-wrap=no -E '!1.2.840.113556.1.4.801=::MAMCAQc=' -E pr=1000/noprompt -z 0 -H ldap://192.0.2.10:389 -D 'ACME\audit' -w 'P@ssw0rd!' -N -b "DC=acme,DC=corp" "(&(objectClass=*))" > ACME-DUMP.ldif
```

2. Dump the Configuration partition (AD CS lives here):

```bash
ldapsearch -LLL -o ldif-wrap=no -E '!1.2.840.113556.1.4.801=::MAMCAQc=' -E pr=1000/noprompt -z 0 -H ldap://192.0.2.10:389 -D 'ACME\audit' -w 'P@ssw0rd!' -N -b "CN=Configuration,DC=acme,DC=corp" "(&(objectClass=*))" > ACME-ADCS-DUMP.ldif
```

3. Convert both dumps into a single `pyldapsearch`-compatible log (append mode):

```bash
python3 ldap2bofhound.py -i ACME-DUMP.ldif -o ACME-PARSED.log
python3 ldap2bofhound.py -i ACME-ADCS-DUMP.ldif -o ACME-PARSED.log
```

Feed `ACME-PARSED.log` to `bofhound` the same way you would use real
`pyldapsearch` output.

## Notes

- If `-o/--output` already exists, the script appends only if the file looks
  like valid `pyldapsearch` flat-text output. Otherwise it refuses to append to
  avoid corrupting an unrelated file (for example, a raw LDIF dump).
- LDIF line continuations (RFC 2849) are supported.
- Some AD CS-related binary attributes (`cACertificate`, `authorityRevocationList`,
  `certificateRevocationList`) are expected to contain DER blobs. If a dump
  contains empty/malformed values, the converter drops those specific values to
  prevent `bofhound` crashes during ASN.1 parsing.
