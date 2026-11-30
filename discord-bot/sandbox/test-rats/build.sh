#!/usr/bin/env bash
# Builds the AntiRat sandbox test mods into out/ (needs only a JDK 21+; Fabric and JNA are stubbed for compiling).
# Every mod does nothing outside the sandbox and only talks to *.antirat-test.invalid - see src/Base.java.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build out && mkdir -p build/stub/net/fabricmc/api build/stub/com/sun/jna/platform/win32 build/stubclasses out
echo 'package net.fabricmc.api; public interface ClientModInitializer { void onInitializeClient(); }' \
  > build/stub/net/fabricmc/api/ClientModInitializer.java
echo 'package com.sun.jna.platform.win32; public final class Crypt32Util { public static byte[] cryptUnprotectData(byte[] d) { throw new UnsupportedOperationException(); } }' \
  > build/stub/com/sun/jna/platform/win32/Crypt32Util.java
javac --release 21 -nowarn -d build/stubclasses $(find build/stub -name '*.java')
# XOR-encrypted webhook path of the "obfuscated" test (key 0x5A)
plain=/api/webhooks/987654321/obfuscated-stealer
OBF=""
for ((i = 0; i < ${#plain}; i++)); do
  OBF+="${OBF:+, }$(( $(printf '%d' "'${plain:i:1}") ^ 0x5A ))"
done
for src in src/mods/*.java; do
  id=$(basename "$src" .java)
  pkg=de.antirat.testrats.${id//-/_}
  # a "// PKG: a.b.c" line in the source picks another package (the camouflage test imitates Fabric's)
  override=$(sed -n 's|^// PKG: *\([A-Za-z0-9_.]*\).*|\1|p' "$src" | head -1)
  [ -n "$override" ] && pkg=$override
  dir=build/$id
  mkdir -p "$dir/src" "$dir/classes"
  sed "s/de\.antirat\.testrats\.PKG/$pkg/" src/Base.java > "$dir/src/Base.java"
  { echo "package $pkg;"; sed "s/OBF_PATH/$OBF/" "$src"; } > "$dir/src/Main.java"
  javac --release 21 -nowarn -cp build/stubclasses -d "$dir/classes" "$dir/src/Base.java" "$dir/src/Main.java"
  cat > "$dir/classes/fabric.mod.json" <<JSON
{
  "schemaVersion": 1,
  "id": "antirat-test-$id",
  "version": "1.0.0",
  "name": "AntiRat test: $id",
  "description": "HARMLESS AntiRat sandbox test mod. Does nothing outside the sandbox; only talks to antirat-test.invalid.",
  "authors": ["DebugSticq"],
  "license": "MIT",
  "environment": "client",
  "entrypoints": { "client": ["$pkg.Main"] },
  "depends": { "fabricloader": ">=0.15.0", "minecraft": "*", "java": ">=21" }
}
JSON
  (cd "$dir/classes" && jar cf "../../../out/antirat-test-$id.jar" .)
  echo "built out/antirat-test-$id.jar"
done
