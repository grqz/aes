This repo implements the AES cipher mathematically in C.  
It's probably the slowest (but constant-time) AES implementation you can find.  
Here, SBOX takes 80 nanoseconds on each byte.

This repo also contains some experiments with x86_64 AVX/AVX2/AES/GFNI/VAES acceleration.  
They are used to implement:  
- GCM's GHASH
- efficient key expansion(E cores do better)
- single block AES cipher
- efficient 128 byte per iteration AES-256-CTR implementation

TODO gcm
