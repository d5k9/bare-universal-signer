# bare-signer

A Bare native addon for secure mnemonic storage and cryptographic signing using HD wallets (BIP-32/BIP-39).

## Features

- Secure mnemonic storage using platform keychain (iOS/macOS) with biometric protection
- HD key derivation (BIP-32/BIP-39/SLIP-10)
- Signing with secp256k1 and ed25519 curves
- `Signer` class for caching unlocked mnemonics with auto-lock

## Installation

```console
npm install bare-signer
```

## API

### Standalone Functions

These functions read from the keychain on each call, requiring biometric authentication every time.

#### `createMnemonic(options)`

Creates a new BIP-39 mnemonic and optionally stores it in the system keychain.

```js
const signer = require('bare-signer')

// Create and store a 12-word mnemonic
await signer.createMnemonic()

// Create a 24-word mnemonic and return it
const mnemonic = await signer.createMnemonic({
  wordCount: 24,
  returnMnemonic: true
})
```

**Options:**
- `wordCount` - Number of words: 12, 15, 18, 21, or 24 (default: 12)
- `returnMnemonic` - Return the mnemonic as a `Uint8Array` (default: false)
- `storeMnemonic` - Store in system keychain (default: true)
- `opts.service` - Keychain service name (default: "bare-signer-service")
- `opts.account` - Keychain account name (default: "mnemonic")
- `opts.access_control` - Biometric requirement (iOS/macOS):
  - `"UserPresence"` - Device passcode or biometrics (default)
  - `"BiometryAny"` - Any enrolled biometric
  - `"BiometryCurrentSet"` - Current enrolled biometrics only

#### `importMnemonic(options)`

Imports an existing mnemonic into the system keychain.

```js
const mnemonic = Buffer.from('abandon abandon abandon ...', 'utf8')
await signer.importMnemonic({ mnemonic })
```

**Options:**
- `mnemonic` - `Uint8Array` containing the mnemonic (required)
- `validate` - Validate mnemonic before storing (default: true)
- `opts` - Keychain options (same as `createMnemonic`)

#### `readMnemonic(options)`

Reads the mnemonic from the system keychain.

```js
const mnemonic = await signer.readMnemonic({
  opts: { title: 'Authenticate to read wallet' }
})
```

**Options:**
- `opts.service` - Keychain service name
- `opts.account` - Keychain account name
- `opts.title` - Biometric prompt title (iOS/macOS)

**Returns:** `Uint8Array`

#### `deleteMnemonic(options)`

Deletes the mnemonic from the system keychain.

```js
await signer.deleteMnemonic()
```

#### `sign(options)`

Signs data using a derived key.

```js
const signature = await signer.sign({
  data: messageHash,
  path: "m/44'/60'/0'/0/0",
  curve: 'secp256k1'
})
```

**Options:**
- `mnemonic` - Use this mnemonic instead of reading from keychain
- `password` - BIP-39 passphrase (default: '')
- `path` - Derivation path (default: "m/44'/60'/0'/0/0")
- `curve` - `"secp256k1"` or `"ed25519"` (default: "secp256k1")
- `data` - Data to sign
- `opts` - Keychain options for reading mnemonic

#### `getPublicKey(options)`

Gets the public key for a derived key.

```js
const pubkey = await signer.getPublicKey({
  path: "m/44'/60'/0'/0/0",
  curve: 'secp256k1'
})
```

**Options:** Same as `sign()` except `data`.

**Returns:** `Uint8Array`

### Signer Class

The `Signer` class caches the unlocked mnemonic in memory, allowing multiple signing operations with a single biometric authentication. The mnemonic is automatically locked after a timeout.

```js
const { Signer } = require('bare-signer')

const signer = new Signer({ autoLockMs: 30000 })

// First call triggers biometric auth, subsequent calls use cached mnemonic
const sig1 = await signer.sign({ data: hash1 })
const sig2 = await signer.sign({ data: hash2 })

// Manually lock when done
signer.lock()
```

#### `new Signer(options)`

**Options:**
- `autoLockMs` - Auto-lock timeout in milliseconds (default: 30000). Set to `0` to disable auto-lock.
- `opts` - Keychain options reused for all operations

#### `signer.sign(options)`

Signs data using the cached mnemonic.

**Options:**
- `password` - BIP-39 passphrase (default: '')
- `path` - Derivation path (default: "m/44'/60'/0'/0/0")
- `curve` - `"secp256k1"` or `"ed25519"` (default: "secp256k1")
- `data` - Data to sign

#### `signer.getPublicKey(options)`

Gets the public key using the cached mnemonic.

**Options:** Same as `sign()` except `data`.

#### `signer.readMnemonic()`

Returns the cached mnemonic as a `Uint8Array`.

#### `signer.lock()`

Clears the cached mnemonic from memory (zeroes the buffer).

#### `signer.isUnlocked()`

Returns `true` if the mnemonic is currently cached.

## Building

<https://github.com/holepunchto/bare-make> is used for compiling the native bindings in [`binding.c`](binding.c).

```console
git submodule update --remote --recursive --init
npm install
```

Script to build ios & ios-simulator bundles:

```console
./rebuild.sh
```

Or manually. Generate the build system for compiling the bindings, optionally setting the `--debug` flag to enable debug symbols and assertions:

```console
npx bare-make generate [--debug]
```

This only has to be run once per repository checkout. When updating `bare-make` or your compiler toolchain it might also be necessary to regenerate the build system. To do so, run the command again with the `--no-cache` flag set to disregard the existing build system cache:

```console
npx bare-make generate [--debug] --no-cache
```

With a build system generated, the bindings can be compiled:

```console
npx bare-make build
```

This will compile the bindings and output the resulting shared library module to the `build/` directory. To install it into the `prebuilds/` directory where the Bare addon resolution algorithm expects to find it, do:

```console
npx bare-make install
```

To make iteration faster during development, the shared library module can also be linked into the `prebuilds/` directory rather than copied. To do so, set the `--link` flag:

```console
npx bare-make install --link
```

Prior to publishing the module, make sure that no links exist within the `prebuilds/` directory as these will not be included in the resulting package archive.

## Publishing

To publish an addon, make sure to first compile bindings for the targets you wish to support. The prebuild workflow defined in [`.github/workflows/prebuild.yml`](.github/workflows/prebuild.yml) automates this process for all [tier 1 targets](https://github.com/holepunchto/bare#platform-support) supported by Bare. The whole process can be handily orchestrated by the [GitHub CLI](https://cli.github.com). As the package version is part of the compiled bindings, make sure to first commit and push a version update:

```console
npm version <increment>
git push
git push --tags
```

To start the prebuild workflow for the newly pushed version, do:

```console
gh workflow run prebuild --ref <version>
```

To watch the status of the workflow run until it finishes, do:

```console
gh run watch
```

When finished, the resulting prebuilds can be downloaded to the `prebuilds/` directory by doing:

```console
gh run download --name prebuilds --dir prebuilds
```

> [!IMPORTANT]
> You still need to manually run `npm pub` to publish the package to npm.

## Dependencies

Addons are rarely self-contained and most often need to pull in external native libraries. For this, <https://github.com/holepunchto/cmake-fetch> should be used. Start by installing the package as a development dependency:

```console
npm i -D cmake-fetch
```

Next, import the package in the [`CMakeLists.txt`](CMakeLists.txt) build definition:

```cmake
find_package(cmake-fetch REQUIRED PATHS node_modules/cmake-fetch)
```

This will make the `fetch_package()` function available. To fetch an external native library, such as <https://github.com/holepunchto/liburl>, add the following line _after_ the `project()` declaration in the build definition:

```cmake
fetch_package("github:holepunchto/liburl")
```

Finally, link the imported native library to the addon:

```cmake
target_link_libraries(
  ${bare_addon}
  PUBLIC
    url
)
```

## Troubleshooting

### Local changes not being reflected after installation

The `bare` CLI statically links built-in native addons using `link_bare_module()` in [`bare/bin/CMakeLists.txt`](https://github.com/holepunchto/bare/blob/main/bin/CMakeLists.txt). If you are working on one of those, `bare` may be loading a cached version of it.

To check the current cache state, do:

```sh
bare --print 'Bare.Addon.cache'
```

To bypass this issue during development, manually bump the `version` field in the `package.json` to invalidate the cache.

## License

Apache-2.0
