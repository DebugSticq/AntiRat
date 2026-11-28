#!/usr/bin/env bash
# Builds antirat-test-rat.jar (needs only a JDK 21+; the Fabric interface is stubbed for compiling).
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/stub/net/fabricmc/api build/classes
echo 'package net.fabricmc.api; public interface ClientModInitializer { void onInitializeClient(); }' > build/stub/net/fabricmc/api/ClientModInitializer.java
javac --release 21 -d build/stubclasses build/stub/net/fabricmc/api/ClientModInitializer.java
javac --release 21 -cp build/stubclasses -d build/classes src/de/antirat/testrat/TestRat.java
cp fabric.mod.json build/classes/
(cd build/classes && jar cf ../../antirat-test-rat.jar .)
echo "built antirat-test-rat.jar"
