> Note: The firmware of the SEP is encrypted by Apple, performing proper reverse engineering isn't possible without a plain version, and none such exists for Apple M based devices, portions can be derived from prior versions for iDevices.

> The largest indicator of a smoking gun is contained in this repo @ `deadbeef_apticket.der` as it is a signature that is valid from `T6041-SDOM1-TssLive-ManifestKey-RevA-DataCenter` for an `SEPNonce` of `DEADBEEF00000000000000000000000000000000`
# Overview
Broad assumptions are made about modern macOS hardware.  One of which is that the hardware is only ever booted from consumer (or public developer) images.  The only known path to booting any non-consumer OS is to use either AppleInternal (Apple Store, GSX, Employee) tooling.  Because of this fact, the assumption is various security features hold as true, including the use of nonces or ART (anti-replay tokens) and UID uniqueness.
### SEP Patching
![[Screenshot 2026-07-23 at 2.01.03 PM.png]]
## FIPS dRNG
Using FIPS mode uses what is known as a `dRNG` (deterministic random number generator).  This is stated in the FIPS specification is to ensure that the RNG function can be tested with repeated inputs as test values to assure correctness.  The conjunct here is that the inputs to the dRNG must themselves never be possible to control or alter.  The SEP contains a small region of EEPROM memory in a physically hardened location to prevent tampering, even in cases of physical access.  The combination of physical hardening and the dRNG would ordinarily mean if the dRNG is fed back it's own output, and the EEPROM was secure, that it would be impossible to control.  An example of such a process that would meet FIPS specification would be something along the lines of:

```psudo
# Setup of the initial value at the factory
NONCE = 0
UID = <RANDOM SEQUENCE>
```

While this is essentially a guess at the FIPS mode function, it would meet the base parameters of being hardware ID bound, deterministic, and would not leak the internal nonce value

```psudo
# Perform a RNG poll
NONCE = ENCRYPT_UID(SHA256(NONCE))
RETURN SHA256("xART" | NOCNE)
```

This would be an absolutely fine case commonly, because the hash would be in it's own key-space, it would not permit user control of any input, and would be deterministic using its own function to change the nonce value.  The nonce would be stored in the EEPROM (Lynx / Ocelot) and therefore tampering proof.  The problem with this is it presumes that no system like SpiderCab [tatsu-tss-internal.apple.com](http://tatsu-tss-internal.apple.com/) and [tss-int.apple.com](http://tss-int.apple.com/) or GSX that can allow for non-production secure code to execute, or worse that generally factory images can be run with limited access to Apple's internal network.  These images include the initial SEP firmware that is used in the on-device generation of the UID (again per Apple's own statements on the topic) and would naturally, allow reseting the NONCE value to 0.  This can in effect roll back the entire anti-replay stack, as well as the entire RNG, thereby allowing one to regenerate random numbers in the same sequence (KEK, VEK, OIK, skep256k1 SSH keys...)
## UID Generation, Fusing and Fixation
Per Apple's own claims, UID is a chip ID based unique value with a random value generated on the chip itself and fused in.  Details matter here.  If the fusing process permits for example 256 bits of data to transition from `0` to `1` in one direction only, then it becomes critically important that at the end of such a sequence a final fuse blow to prevent any further fusing.  This must also be in an assured code path so that the entire operation is atomic.  If there is no final fuse that prevents further bit transitions, then one could simply continue to generate UID keys on top of the key until all bits are `1`.  If there's not sufficient assurance that the operation is atomic, and secure, then a UID pre-image is possible.  If it is atomic, and secure, then any refurbished device would contain a UID that may have been used on prior material with no ability to rotate the key.  All of these cases weaken the assurances about UID.  Moreover, like observed for various forms of Cryptex selectors, one could also simply set N bits of the 256 to `1` in the high order bits to substantively diminish the size of the size of the key-space without appearing to have done so, or in the worst case having all bits `1` effectively burns in a "clear key".

## Contents of EEPROM
EEPROM is likely a mixture of some effaceable storage and some non-effaceable storage.  This is because when a data wipe occurs, the disk key must be wiped, but if the signing key hierarchy use for LocalPolicy/xART/SEPNonce/APNonce were wiped, it would be unable to boot to recovery.

Non-Effaceable (These persist a device wipe)
* Factory "Seal"
* KEK
* APNonce
* SEPNonce
* OIK
* UIK
Effaceable
* VEK
* Some key for iCloud Keychain protection...

 The critical error is obvious in this diagram.  Instead of a two stage mixture of `Hardware Key 1` then the `User Password` the crypto material is placed together.  This means unless a user is willing to set a fully random password on first boot, and never again use that password, an attacker can derive the value and derive a fixed value for the key.  One would have to loose control of their own SKP to have adequate protection, thereby also loosing access to perform change or attestation of the machines security properties.  This becomes more troubling when the `xART` can also be rolled back or controlled via a `dRNG`.  
 ![[Screenshot 2026-07-23 at 1.19.30 PM.png]]
 The defect here is that every part of that diagram is a potential way to fixate the long-term SKP prior to any user or UID protections.  The primary mutable data in the process of measurement is the LocalPolicy, but with the advent of `lpolrestore` this value can and often is provided during the boot flow.  Mixing the hardware measurements with a null LocalPolicy provide a pre-image attack vector to the long-term SKP.  A patch written previously attempted to resolve this:
 https://github.com/libimobiledevice/idevicerestore/pull/459
 ![[Screenshot 2026-07-23 at 1.29.25 PM.png]]
 This means that the `long-term SKP` is derived to a fixed value no-matter how many times the device is restored, and is protected by UID / the user password too late in the game.  A decoded form of the "null-lpol" (effectively the same as what would happen if its doesn't exist, but also not the same as not-existing...) is here:
 ```
 openssl asn1parse -inform DER -in ~/Documents/base_lpol     
    0:d=0  hl=2 l=  20 cons: SEQUENCE          
    2:d=1  hl=2 l=   4 prim: IA5STRING         :IM4P
    8:d=1  hl=2 l=   4 prim: IA5STRING         :lpol
   14:d=1  hl=2 l=   3 prim: IA5STRING         :1.0
   19:d=1  hl=2 l=   1 prim: OCTET STRING      [HEX DUMP]:00
 ```
This validates because it has no conflicting values, but at the same time isn't the same as having no policy.  I suspect this is the difference between those APTicket hash values as one is likely a concat of "" vs a concat of the above.  This is exactly how the long-term SKP can be fixated for a singular device.
## A Tale of Two Hashes
Inside the `iSCPreboot` volume the path of `SystemRecovery` (Known as OTR or "one-true recovery") has subdirectories with the SHA384 of the BAA derived set of values.  One can observe here that one such directory is in fact a symbolic link to the other.  The only way that both "hashes" can be valid for the same result, are if the measurements above such derivation are valid in both cases.  Since the inner contents of the ticket are valid in one case but not the other, this implies that one case is a simple hash, the other may be a concatenation of something like the local policy or other value from NVRAM.  Inside of these folders the SHA384 of `apticket.der` matches the value of the folder name, meaning that the symbolic links reference an expected value that somehow differs, such as a different hardware measurement.
![[Screenshot 2026-07-23 at 1.43.30 PM.png]]
More interesting is the difference of these two values, where one is clearly a lolz...
![[Screenshot 2026-07-23 at 1.51.15 PM.png]]
It is in the opinion of this engineer that the `BNCH` (Boot Nonce Cryptographic Hash) should never be `DEADBEEF`.  The simplest interpretation of this, is that an invalid future OS version ticket is being placed to cause the system to "kick-back" to the prior version.  This prior version includes the restore ram-disk in it's values and so this kick-back validation isn't going through as complete a flow.  It also permits kicking into an update process 
### Dangers of APTicket Source
No clear indicator for an APTicket exists to determine if it is to be used over USB for the bringup of recovery, or if its can be used untethered.  This means that if the version with `rdsk` or a factory boot spat is in fact persisted to disk, a non-secure bringup can occur.  While protections were added via BPR (boot progress register) to protect keys, this isn't really useful to ensure that disk boot and USB boot have separate types of ticket.
### uCRT for Factory Process
uCRT is typically based on the iCloud user of the device.  This means that it should be issued by iCloud services to a particular iCloud DSID.  This is an alternative "factory mode" user-certificate.
```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4162779901080043035 (0x39c52a43c202fe1b)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: CN=SEP Root CA, O=Apple Inc., ST=California
        Validity
            Not Before: Apr 25 23:45:47 2016 GMT
            Not After : Jun 24 21:43:24 2029 GMT
        Subject: ST=California, O=Apple Inc., CN=FDRDC-UCRT-SUBCA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:68:37:36:3b:f3:2b:b9:8b:cf:54:f6:94:6c:a4:
                    7b:45:1c:e7:eb:a0:75:e3:ff:0a:a1:43:2c:10:36:
                    fb:9c:79:06:10:c5:fa:78:2f:b4:81:2b:46:1d:ee:
                    07:60:ca:cb:c9:67:1a:a7:5b:43:15:89:84:0f:29:
                    06:43:7b:8c:d9
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Subject Key Identifier: 
                B4:AA:3A:43:AD:1B:E5:7E:CE:0A:0C:38:1A:B5:D2:19:CB:95:35:B3
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Authority Key Identifier: 
                58:EF:D6:BE:C5:82:B0:54:CD:18:A6:84:AD:A2:F6:7B:7B:3A:7F:CF
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            1.2.840.113635.100.6.44: critical
                ..ucrt
```
It also appears to travel with `sdcrt.der` which is some form of SEP Delegation certificate (thereby allowing control of the SEP outside of the normal Apple controlled tree).  The issuer is Apple controlled, and permits the local BAA to control and load `sep-patches.im4`.  This is also interesting as it's passed via an OOB request.
```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 1766549755713 (0x19b4e921741)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN=Basic Attestation SEP App Sub CA1, O=Apple Inc., C=US
        Validity
            Not Before: Dec 23 04:15:55 2025 GMT
            Not After : Dec 26 04:15:55 2025 GMT
        Subject: CN=6c39cb7b6ffba094113555cd36d607cab022ea0a6547f22a01c0a584c199209c, OU=BAA Certification, O=Apple Inc., ST=California
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:15:c7:88:7b:ad:a1:da:a3:34:5b:03:c9:3b:b2:
                    ff:08:ff:dd:78:31:09:b0:78:f0:ae:ce:70:7e:d9:
                    3c:e0:ee:af:c1:93:00:97:fe:6c:4f:c7:68:9e:39:
                    38:2d:65:ef:39:b5:dc:31:be:dc:36:69:d2:bd:47:
                    72:8c:8b:02:d7:a5:21:87:e5:77:32:45:e4:3f:08:
                    70:d1:e9:75:1b:a9:f9:ec:9b:43:9b:f0:b4:3d:2b:
                    2e:19:aa:71:d0:f3:17
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Authority Key Identifier: 
                B3:E3:B6:45:5A:7B:D2:38:60:E3:75:94:0D:25:11:A5:D4:42:A1:9A
```
Effectively the system's trust hierarchy has been transitioned from one of Apple's controlled CAs to the inbuilt CA tree based on the BAA system.
# Apple NAND Storage - NVMe NS1/2
 ![](https://documents.lucid.app/documents/758101db-dcff-4430-b6d6-12c2ad444fc4/pages/0_0?a=3056&x=-2317&y=-1539&w=2728&h=3053&store=1&accept=image%2F*&auth=LCA%2024f5f04963785c6daf4b330e2f2c76651120b1cfd2c83e500b4a458e012b3c05-ts%3D1784832848)
# DataCenter vs Factory Trust

T6041-SDOM1-TssLive-ManifestKey-RevA-DataCenter