#!/usr/bin/env bash
# Kotlin/JNA macOS/JVM host only. All compiler/dependency jars must already be
# cached from local Android builds; never downloads or changes app dependencies.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ "$(uname -s)" == Darwin ]] || { echo 'macOS JVM host required; unrun' >&2; exit 1; }
work="$(mktemp -d /tmp/duetvault-peer-jvm.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
cd "$root"
java_home="${JAVA_HOME:-$(/usr/libexec/java_home -v 17)}"
java="$java_home/bin/java"
[[ -x "$java" ]] || { echo 'Cached JDK17 required; unrun' >&2; exit 1; }
"$java" -version 2>&1 | grep -Eq 'version "17([.]|")' || { echo 'JDK17 required; unrun' >&2; exit 1; }
cache="${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1"
jar() {
  local parent="$cache/$1/$2/$3" file
  [[ -d "$parent" ]] || { echo "Missing cached host compiler/dependency $2:$3; unrun" >&2; return 1; }
  file="$(find "$parent" -type f -name "$2-$3.jar")"
  [[ -f "$file" ]] || { echo "Missing/ambiguous cached jar $2:$3; unrun" >&2; return 1; }
  printf '%s' "$file"
}
version=2.1.0
compiler="$(jar org.jetbrains.kotlin kotlin-compiler-embeddable "$version")"
stdlib="$(jar org.jetbrains.kotlin kotlin-stdlib "$version")"
script="$(jar org.jetbrains.kotlin kotlin-script-runtime "$version")"
reflect="$(jar org.jetbrains.kotlin kotlin-reflect 1.6.10)"
daemon="$(jar org.jetbrains.kotlin kotlin-daemon-embeddable "$version")"
trove="$(jar org.jetbrains.intellij.deps trove4j 1.0.20200330)"
coroutines="$(jar org.jetbrains.kotlinx kotlinx-coroutines-core-jvm 1.6.4)"
annotations="$(jar org.jetbrains annotations 13.0)"
jna="$(jar net.java.dev.jna jna 5.19.1)"
gson="$(jar com.google.code.gson gson 2.10.1)"
compiler_cp="$compiler:$stdlib:$script:$reflect:$daemon:$trove:$coroutines:$annotations"
runtime_cp="$stdlib:$jna:$gson:$coroutines:$annotations"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}"
# Never put the opt-in fixture FFI dylib in any caller/shared target. The
# workspace DB test cache remains separately configurable; EXIT removes every
# fixture-bearing compiler artifact regardless of failure or timeout.
core_target="$work/core-target"
mkdir -p "$core_target"
core_target="$(cd -- "$core_target" && pwd -P)"
CARGO_TARGET_DIR="$core_target" cargo build --locked --offline -p duovault-vault-dev --features peer-upload-fixture -p uniffi-bindgen
lib="$core_target/debug/libduovault_vault_dev.dylib"
"$core_target/debug/uniffi-bindgen" generate --library "$lib" --language kotlin --out-dir "$work" --no-format
"$java" -cp "$compiler_cp" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
   -no-stdlib -no-reflect -jvm-target 17 -Werror -classpath "$runtime_cp" -d "$work/classes" \
   "$work/uniffi/duovault_vault_dev/duovault_vault_dev.kt" tools/mobile/peer_exchange_host.kt
# The Rust harness scrubs child env. Use an executable with fixed cached paths;
# only synthetic capability env passes through. No credentials in argv.
python3 - "$work/dev-peer-upload-host" "$java" "$core_target/debug" "$work/classes:$runtime_cp" <<'PY'
import pathlib, shlex, sys
p, java, library, cp = sys.argv[1:]
path=pathlib.Path(p)
path.write_text('#!/bin/sh\nexec '+shlex.join([java, '-Djna.library.path='+library, '-Dduetvault.fixture.library='+str(pathlib.Path(library)/'libduovault_vault_dev.dylib'), '-cp', cp, 'Peer_exchange_hostKt'])+'\n')
path.chmod(0o700)
PY
DUETVAULT_PEER_UPLOAD_HOST_BIN="$work/dev-peer-upload-host" python3 -Bu tools/db/test_pg17.py --peer-exchange-host-tests
