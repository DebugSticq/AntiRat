#!/usr/bin/env python3
"""Same encoding as the Gradle task 'encodeRules' / RuleSet.encode (for local testing)."""
import sys
key = b"AntiRat/rules/v1"
plain = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(b"ARR1" + bytes(b ^ key[i % len(key)] for i, b in enumerate(plain)))
