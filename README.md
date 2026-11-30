# SpawnDev.SpawnJS.Cryptography

[![NuGet](https://badge.fury.io/nu/SpawnDev.SpawnJS.Cryptography.svg?delta=9&label=SpawnDev.SpawnJS.Cryptography)](https://www.nuget.org/packages/SpawnDev.SpawnJS.Cryptography)

.Net cryptography library for .Net, .Net Web APIs, and .Net apps. Supports browser and non-browser platforms.

### The problem this library solves
Most of Microsoft's System.Security.Cryptography library is marked `[UnsupportedOSPlatform("browser")]`. To work around this limitation, the browser's built in [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto) API is used when running in the browser and Microsoft's System.Security.Cryptography libraries are used when running on non-browser platforms.

### Features
- AES-GCM - symmetric encryption and decryption
- AES-CBC - symmetric encryption and decryption
- ECDH - shared secret generation (enables asymmetric encryption)
- ECDSA - data signing and verification
- Ed25519 - data signing and verification (EdDSA, RFC 8032)
- SHA - data hashing
- Key persistence - save an Ed25519 key (a device identity) and load it after a restart, non-extractable keys included

### PortableCrypto Classes
The classes `DotNetCrypto`, `BrowserWASMCrypto`, and `BrowserWASMCrypto` all inherit from [`PortableCrypto`](#portablecrypto-abstract-class) to provide a shared interface to common cryptography methods regardless of the platform the app is being executed on.

### IPortableCrypto Interface
PortableCrypto implements the IPortableCrypto interface. Therefore all implementing classes, `DotNetCrypto`, `BrowserWASMCrypto`, and `BrowserWASMCrypto`, implement it also.
   
**DotNetCrypto**  
- Uses .Net System.Security.Cryptography on the executing platform
- Browser platform not supported
- Supports non-browser platforms (windows, linux, etc)
- Targets .Net server, .Net Web APIs, any non-browser platform .Net Apps
    
**BrowserWASMCrypto**
- Uses SpawnJSRuntime to access the browser's [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto) API
- Supports only WebAssembly rendering
- Targets the browser via .Net WebAssembly

### Getting started

Add the Nuget package
```nuget
dotnet add package SpawnDev.SpawnJS.Cryptography
```

#### .Net Server Project
.Net Server Program.cs
```cs
// Crypto for the server. Uses System.Security.Cryptography.
builder.Services.AddSingleton<DotNetCrypto>();
```

#### .Net WebAssembly
WebAssembly Program.cs 
```cs
// Add SpawnJSRuntime service
builder.Services.AddSpawnJSRuntime();

// Crypto for the browser. Uses the browser's SubtleCrypto API via IJSInProcessRuntime.
// Supports only WebAssembly rendering
builder.Services.AddScoped<BrowserWASMCrypto>();
```

### SHA Example
- The below example, taken from the demo project, runs in .Net server side rendering to test SHA hashing using the DotNetCrypto on the server and BrowserWASMCrypto using SpawnJSRuntime to run on the client browser.
```cs
var data = new byte[] { 0, 1, 2 };
// - Server
// DotNetCrypto indicated by the appended D, executes on the server using Microsoft.Security.Cryptography
var hashD = await DotNetCrypto.Digest("SHA-512", data);

// - Browser
// BrowserWASMCrypto indicated by the appended B, executes on the browser using Javascript's SubtleCrypto APIs
var hashB = await BrowserWASMCrypto.Digest("SHA-512", data);

// verify the hashes match
if (!hashB.SequenceEqual(hashD))
{
    throw new Exception("Hash mismatch");
}
```

### ECDH Example
- The below example, taken from the demo project, runs in .Net server side rendering to test ECDH using the DotNetCrypto on the server and BrowserWASMCrypto using IJSRuntime to run on the client browser.
```cs
// - Server
// generate server ECDH key
var ecdhD = await DotNetCrypto.GenerateECDHKey();
// export ecdhD public key for browser to use
var ecdhDPublicKeyBytes = await DotNetCrypto.ExportPublicKeySpki(ecdhD);

// - Browser
// generate browser ECDH key
var ecdhB = await BrowserWASMCrypto.GenerateECDHKey();
// export ecdhB public key for server to use
var ecdhBPublicKeyBytes = await BrowserWASMCrypto.ExportPublicKeySpki(ecdhB);

// - Server
// import the browser's ECDH public key using DotNetCrypto so DotNetCrypto can work with it
var ecdhBPublicKeyD = await DotNetCrypto.ImportECDHKey(ecdhBPublicKeyBytes);
// create shared secret
var sharedSecretD = await DotNetCrypto.DeriveBits(ecdhD, ecdhBPublicKeyD);

// - Browser
// import the server's ECDH public key using BrowserWASMCrypto so BrowserWASMCrypto can work with it
var ecdhDPublicKeyB = await BrowserWASMCrypto.ImportECDHKey(ecdhDPublicKeyBytes);
// create shared secret
var sharedSecretB = await BrowserWASMCrypto.DeriveBits(ecdhB, ecdhDPublicKeyB);

// verify the shared secrets match
if (!sharedSecretB.SequenceEqual(sharedSecretD))
{
    throw new Exception("Shared secret mismatch");
}
```

## PortableCrypto Abstract Class

### SHA - Data Hashing

#### `Task<byte[]> Digest(string hashName, byte[] data)`
- Hash the specified data using the specified hash algorithm

### ECDH - Shared secret generation

#### `Task<PortableECDHKey> GenerateECDHKey(string namedCurve = NamedCurve.P521, bool extractable = true)`
- Generate a new ECDH crypto key

#### `Task<byte[]> ExportPublicKeySpki(PortableECDHKey key)`
- Export the ECDH public key in Spki format

#### `Task<byte[]> ExportPrivateKeyPkcs8(PortableECDHKey key)`
- Export the ECDH private key in Pkcs8 format

#### `Task<PortableECDHKey> ImportECDHKey(byte[] publicKeySpki, string namedCurve = NamedCurve.P521, bool extractable = true)`
- Import the ECDH public key

#### `Task<PortableECDHKey> ImportECDHKey(byte[] publicKeySpki, byte[] privateKeyPkcs8, string namedCurve = NamedCurve.P521, bool extractable = true)`
- Import the ECDH private key

#### `Task<byte[]> DeriveBits(PortableECDHKey localPartyKey, PortableECDHKey otherPartyKey, int bitLength)`
- Create a shared secret that is cross-platform compatible

#### `Task<byte[]> DeriveBits(PortableECDHKey localPartyKey, PortableECDHKey otherPartyKey)`
- Create a shared secret that is cross-platform compatible

### ECDSA - Data Signing

#### `Task<PortableECDSAKey> GenerateECDSAKey(string namedCurve = NamedCurve.P521, bool extractable = true)`
- Generate a new ECDSA key

#### `Task<byte[]> ExportPublicKeySpki(PortableECDSAKey key)`
- Exports the ECDSA public key in Spki format

#### `Task<byte[]> ExportPrivateKeyPkcs8(PortableECDSAKey key)`
- Exports the ECDSA private key in Pkcs8 format

#### `Task<PortableECDSAKey> ImportECDSAKey(byte[] publicKeySpkiData, string namedCurve = NamedCurve.P521, bool extractable = true)`
- Import an ECDSA public key

#### `Task<PortableECDSAKey> ImportECDSAKey(byte[] publicKeySpkiData, byte[] privateKeyPkcs8Data, string namedCurve = NamedCurve.P521, bool extractable = true)`
- Import an ECDSA public and private key

#### `Task<bool> Verify(PortableECDSAKey key, byte[] data, byte[] signature, string hashName = HashName.SHA512)`
- Verify a data signature

#### `Task<byte[]> Sign(PortableECDSAKey key, byte[] data, string hashName = HashName.SHA512)`
- Sign data using an ECDSA key

### Ed25519 - Data Signing (EdDSA, RFC 8032)
Ed25519 uses a fixed curve (Curve25519) and fixed hash (SHA-512). No curve or hash parameters needed. Browser backends use WebCrypto when available (Chrome 137+, Firefox 129+, Safari 17+), with automatic fallback to a pure managed C# implementation on older browsers.

#### `Task<PortableEd25519Key> GenerateEd25519Key(bool extractable = true)`
- Generate a new Ed25519 key pair

#### `Task<byte[]> ExportPublicKeySpki(PortableEd25519Key key)`
- Export the Ed25519 public key in SPKI format

#### `Task<byte[]> ExportPrivateKeyPkcs8(PortableEd25519Key key)`
- Export the Ed25519 private key in PKCS8 format

#### `Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, bool extractable = true)`
- Import an Ed25519 public key

#### `Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, byte[] privateKeyPkcs8Data, bool extractable = true)`
- Import an Ed25519 public and private key

#### `Task<byte[]> Sign(PortableEd25519Key key, byte[] data)`
- Sign data using an Ed25519 key

#### `Task<bool> Verify(PortableEd25519Key key, byte[] data, byte[] signature)`
- Verify an Ed25519 signature

#### `bool PortableEd25519Key.HasPrivateKey`
- True when the key holds a private key (it can sign); false for a public-only key (for example a peer's key imported from its SPKI), which can only verify. Independent of `Extractable`: a non-extractable key has a private key that cannot be exported.

### Key persistence - Ed25519

Keep a device's Ed25519 key across restarts without making it extractable.

#### `Task SaveEd25519KeyAsync(PortableEd25519Key key, string name)`
- Saves the key in this platform's key store under `name`, replacing any key saved under that name. The write is atomic: a reader sees the old key or the new one, never a partial one.
- A public-only key (`HasPrivateKey` false) can be saved too, for example to pin a peer's public key.

#### `Task<PortableEd25519Key?> LoadEd25519KeyAsync(string name)`
- Loads the key saved under `name` with the extractability and the private / public-only state it was saved with. Returns `null` when nothing is saved under that name. The caller owns (and disposes) the key.

#### `Task<bool> DeleteKeyAsync(string name)`
- Deletes the key saved under `name`. Returns `true` when a key was deleted, `false` when none was saved under that name.

Names are 1 to 100 characters from `A-Z a-z 0-9 . _ -`, must not start with `.`, and are case-sensitive on every platform. Anything else throws `ArgumentException`.

```cs
// first run: create the device key, non-extractable, and keep it
var key = await crypto.LoadEd25519KeyAsync("device");
if (key == null)
{
    key = await crypto.GenerateEd25519Key(extractable: false);
    await crypto.SaveEd25519KeyAsync(key, "device");
}
// every later run loads the same key; it still cannot be exported
var signature = await crypto.Sign(key, data);
```

#### Security model

**Browser (`BrowserWASMCrypto`, WebCrypto Ed25519)**
- The key is stored as its `CryptoKey` objects, by structured clone, in IndexedDB (database `SpawnDev.SpawnJS.Cryptography.Keys`, object store `ed25519`, keyed by name), in one readwrite transaction with strict durability. It is never exported.
- A key created with `extractable: false` is still non-extractable after it is loaded: the browser does not let any script, this library included, read its private key bytes, from memory or from the store.
- The store belongs to the origin. Any script running on the same origin can open it, load the stored `CryptoKey` and sign with it; it cannot export it. Keep untrusted script off the origin that holds the key.
- At rest the browser keeps IndexedDB in its profile folder on disk; protecting that folder is up to the browser and the OS.
- Clearing the site's data (or a private window closing) deletes the store, and with it the key.
- Where there is no `indexedDB` (for example a .NET WebAssembly app running under Node), save, load and delete throw `NotSupportedException`.

**Browser without WebCrypto Ed25519 (the managed fallback)**
- The key is a managed `DotNetEd25519Key`; there is no `CryptoKey` to clone, so the only way to store it is as its SPKI and PKCS#8 bytes, which any script on the origin could read.
- So only a key created with `extractable: true` is saved (its owner can export those bytes anyway); a non-extractable managed key is refused with `InvalidOperationException` (`BrowserWASMCrypto.ManagedNonExtractableSaveMessage`). A public-only managed key stores its SPKI only.
- Loading a managed record imports it through the loading instance (extractable), so it becomes a WebCrypto key in a browser that has WebCrypto Ed25519. `IsWebCryptoEd25519SupportedAsync()` tells you which case you are in.

**Desktop (`DotNetCrypto`)**
- One file per key: `<KeyStoreDirectory>/ed25519/<hex of the UTF-8 name>.key` (hex so names that differ only in case stay distinct on case-insensitive file systems). `KeyStoreDirectory` defaults to `DotNetCrypto.DefaultKeyStoreDirectory`, `SpawnDev.SpawnJS.Cryptography/Keys` under the user's local application data folder (Windows `%LOCALAPPDATA%`, Linux `~/.local/share`, macOS `~/Library/Application Support`); set it per instance to keep an app's keys apart.
- The file holds the key's SPKI and PKCS#8. It is written to a temporary file in the same folder, flushed to disk and renamed over the old one.
- Windows: the SPKI and PKCS#8 are encrypted with DPAPI (`ProtectedData`, CurrentUser scope, the key name as entropy). Only the same Windows user account can decrypt them (DPAPI CurrentUser); a file copied or renamed to another key name does not load; a file that claims no protection is refused.
- Linux and macOS: the file is created owner-only (0600) in an owner-only (0700) folder. It is protected by those file permissions alone: root, anyone who can act as that user, and anyone who can read the disk (unless the disk is encrypted) can read the key.
- On every OS the boundary is the user account: any process running as that user can load the key (on Windows DPAPI CurrentUser decrypts for any process of that user), just as it could read the key from the memory of the process that holds it.
- Non-extractable keys ARE saved. Saving into the library's own store is not an export: the private key bytes never reach the caller, and the loaded key is again non-extractable (`ExportPrivateKeyPkcs8` throws, as in 2.1.5). That is the same thing a browser does with a non-extractable `CryptoKey` saved to IndexedDB. Requiring `extractable: true` instead would make the device key exportable by any code that holds it, which is weaker than storing it.
- A corrupt or tampered file, or one whose private key does not match its public key, throws `CryptographicException` on load.

### AES-GCM - Data Encryption

#### `Task<PortableAESGCMKey> GenerateAESGCMKey(byte[] secret, int iterations = 25000, string hashName = HashName.SHA256, int keySizeBytes = 32, int tagSizeBytes = 16, int nonceSizeBytes = 12, bool extractable = true)`
- Generate an AES-GCM key using a secret byte array

#### `Task<PortableAESGCMKey> GenerateAESGCMKey(byte[] secret, byte[] salt, int iterations = 25000, string hashName = HashName.SHA256, int keySizeBytes = 32, int tagSizeBytes = 16, int nonceSizeBytes = 12, bool extractable = true)`
- Generate an AES-GCM key using a secret byte array and a salt

#### `Task<byte[]> Encrypt(PortableAESGCMKey key, byte[] plainBytes)`
- Encrypt data using an AES-GCM key

#### `Task<byte[]> Decrypt(PortableAESGCMKey key, byte[] encryptedData)`
- Decrypt data using an AES-GCM key