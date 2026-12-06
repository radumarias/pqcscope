module example.com/fx

go 1.22 // EXPECT toolchain_pin (pre-1.24: no default X25519MLKEM768)

require github.com/golang-jwt/jwt/v5 v5.2.1
