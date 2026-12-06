#!/bin/sh
openssl s_server -accept 4433 -groups X25519:prime256v1 -cert s.pem
openssl s_client -connect localhost:4433 -groups X25519MLKEM768:X25519
# openssl s_server -groups P-256   (commented out)
