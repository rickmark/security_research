Note: The firmware of the SEP is encrypted by Apple, performing proper reverse engineering isn't possible without a plain version, and none such exists for Apple M based devices, portions can be derived from prior versions for iDevices

# Overview

Broad assumptions are made about modern macOS hardware.  One of which is that the hardware is only ever booted from consumer (or public developer) images.  The only known path to booting any non-consumer OS is to use either AppleInternal (Apple Store, GSX, Employee) tooling.  Because of this fact, the assumption is various security features hold as true, including the use of nonces or ART (anti-replay tokens).  Using FIPS mode uses what is known as a dRNG (deterministic random number generator).  This is stated in the FIPS specification is to ensure that the RNG function can be tested with repeated inputs as test values to assure correctness.  The conjunct here is that the inputs to the dRNG must themselves never be possible to control or alter.  The SEP contains a small region of EEPROM memory in a physically hardened location to prevent tampering, even in cases of physical access.  The combination of physical hardening and the dRNG would ordinarily mean if the dRNG is fed back it's own output, and the EEPROM was secure, that it would be impossible to control.  An example of such a process that would meet FIPS specification would be something along the lines of:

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

This would be an absolutely fine case commonly, because the hash would be in it's own key-space, it would not permit user control of any input, and would be deterministic using its own function to change the nonce value.  The nonce would be stored in the EEPROM (Lynx / Ocelot) and therefore tampering proof.  The problem with this is it presumes that no system like SpiderCab [tatsu-tss-internal.apple.com](http://tatsu-tss-internal.apple.com/) and [tss-int.apple.com](http://tss-int.apple.com/) or GSX that can allow for non-production secure code to execute, or worse that generally factory images can be run with limited access to Apple's internal network.  These images include the initial SEP firmware that is used in the on-device generation of the UID (again per Apple's own statements on the topic) and would naturally, allow reseting the NONCE value to 0.  This can in effect roll back the entire anti-replay stack, as well as the entire RNG, thereby allowing one to regenerate random numbers in the same sequence (KEK, VEK, OIK, skep256k1 SSH keys...)

## UID Generation, Fusing and Fixation
Per Apple's own claims, UID is a chip ID based unique value with a random value generated on the chip itself and fused in.  Details matter here.  If the fusing process permits for example 256 bits of data to transition from `0` to `1` in one direction only, then it becomes critically important that at the end of such a sequence a final fuse blow to prevent any further fusing.  This must also be in an assured code path so that the entire operation is atomic.  If there is no final fuse that prevents further bit transitions, then one could simply continue to generate UID keys on top of the key until all bits are `1`.  If there's not sufficient assurance that the operation is atomic, and secure, then a UID pre-image is possible.  If it is atomic, and secure, then any refurbished device would contain a UID that may have been used on prior material with no ability to rotate the key.  All of these cases weaken the assurances about UID.  Moreover, like observed for various forms of Cryptex selectors, one could also simply set N bits of the 256 to `1` in the high order bits to substantively diminish the size of the size of the key-space without appearing to have done so, or in the worst case having all bits `1` effectively burns in a "clear key".
