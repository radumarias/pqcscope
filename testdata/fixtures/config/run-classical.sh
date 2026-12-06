#!/bin/sh
exec java -Djdk.tls.namedGroups=secp256r1,x25519 -jar app.jar
