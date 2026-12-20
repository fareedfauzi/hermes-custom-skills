# Android and Java Static Analysis Reference

## Format routing

| Input | Primary evidence path | Cross-check / special handling |
|---|---|---|
| CLASS | `javap -c -p -s -verbose`; Vineflower source | JADX independent source/smali view |
| JAR | safe ZIP inventory; original CLASS files; Vineflower | `jarsigner -verify -verbose -certs`; JADX cross-check |
| AAR | safe unzip; analyze `classes.jar` and bounded `libs/*.jar` separately | preserve AAR → JAR → CLASS provenance; inventory manifest/res/assets/jni |
| DEX | baksmali exact disassembly; JADX source/xrefs | preserve checksum failures and unresolved instructions as gaps |
| APK | JADX + Apktool decode-only | `aapt2` for manifest/resources; `apksigner` for signing schemes; baksmali per DEX |
| Multidex APK | enumerate every standard `classes*.dex` and assign classes to the correct parent | retain cross-DEX calls and unresolved external nodes |

Do not use Java-to-DEX conversion for ordinary CLASS/JAR analysis. Use conversion only to create benign test fixtures or when a separately documented tool limitation requires it.

## Static command recipes

Discover paths and versions first:

```bash
command -v jadx apktool java javap jarsigner keytool aapt2 apksigner
jadx --version
apktool --version
java -version
```

JADX static export:

```bash
jadx --config none -d jadx-out input.apk
jadx --config none --call-graph json -d jadx-out input.apk
```

Apktool decode-only:

```bash
apktool d -f input.apk -o apktool-out
```

Do not run `apktool b` during a static-only task.

Exact DEX disassembly:

```bash
java -jar /path/to/baksmali-fat.jar d classes.dex -o smali-out
```

JVM bytecode and source:

```bash
javap -c -p -s -verbose -classpath input.jar com.example.ClassName
java -jar /path/to/vineflower.jar input.jar vineflower-out
```

Android manifest/resources:

```bash
aapt2 dump badging input.apk
aapt2 dump xmltree input.apk --file AndroidManifest.xml
```

APK signatures and certificates:

```bash
apksigner verify --verbose --print-certs input.apk
jarsigner -verify -verbose -certs input.jar
keytool -printcert -file certificate.der
```

Treat verifier success as package integrity, not signer trust.

## Provenance model

Use content-derived artifact IDs and explicit parent edges. A useful chain is:

```text
APK/AAR/JAR root
  -> archive child (classes.dex, classes.jar, resource, native library)
    -> class
      -> method
```

Every physical artifact record should include:

- ID, kind, original name, normalized container path;
- parent ID and root ID;
- SHA-256, byte size, compression method;
- exported evidence path, if preserved;
- parser/decompiler status and truncation state.

Reject duplicate IDs, missing parents, cycles, path escapes, and exported files whose hash differs from the catalog.

## Android manifest fields

Record at least:

- package, version code/name, min/target/compile SDK;
- application class, debuggable, backup, cleartext, network-security-config;
- permissions and permission declarations;
- activities, aliases, services, receivers, providers;
- exported/enabled state, component permission, process;
- intent actions/categories/data and main launcher activity;
- package visibility queries.

Parse XML with external entities, XInclude, and external DTD/schema access disabled.

## Certificate evidence

For APKs record:

- verified signing schemes (v1/v2/v3/v3.1/v4 when supported);
- signer chain DER SHA-256 and SPKI SHA-256;
- subject, issuer, serial, validity interval, signature algorithm;
- signing lineage, warnings, and errors.

For JAR/AAR containers, inventory `META-INF` signature files and optionally verify entries with JDK tooling after archive-safety checks.

## Indicator categories

Keep deterministic, source-linked indicators for:

- reflection and method handles;
- dynamic class loading and downloaded DEX/JAR/APK paths;
- JNI declarations and `System.loadLibrary`;
- process execution and shell commands;
- WebView JavaScript bridges;
- networking, cryptographic, certificate, and trust APIs;
- URLs, domains, IP addresses, email addresses, filesystem paths;
- high-entropy, unicode, or unusually short identifiers.

Each indicator should point to its artifact, class/method/resource, and bytecode offset where available. Label the catalog `heuristic_only: true`.

## Safety limits

Apply explicit caps for:

- archive entries, nested depth, aggregate expanded bytes, and compression ratio;
- classes, methods, instructions, xrefs, call edges, strings, and string length;
- resource count, per-resource bytes, and total extracted resources;
- decompiler output bytes and per-tool wall-clock time;
- native library extraction bytes.

Record every truncation in completeness metadata and analysis gaps. Never silently omit over-limit evidence.
