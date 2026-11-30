using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography
{
    /// <summary>
    /// PortableCrypto base class shared by all implementations
    /// </summary>
    public abstract partial class PortableCrypto : IPortableCrypto
    {
        /// <summary>
        /// Creates a platform-appropriate implementation of the PortableCrypto class for cryptographic operations.
        /// </summary>
        /// <remarks>This method automatically selects the correct cryptography implementation based on
        /// the runtime environment. Use this method to ensure compatibility across Blazor WebAssembly and other .NET
        /// platforms.</remarks>
        /// <returns>A PortableCrypto instance suitable for the current platform. Returns a BrowserWASMCrypto instance when
        /// running in a browser environment; otherwise, returns a DotNetCrypto instance.</returns>
        public static PortableCrypto CreateCrypto()
        {
            if (OperatingSystem.IsBrowser())
            {
                return new BrowserWASMCrypto(SpawnJSRuntime.Instance);
            }
            else
            {
                return new DotNetCrypto();
            }
        }
        // Digest
        /// <summary>
        /// Hash data using the specified hash algorithm
        /// </summary>
        /// <param name="hashName"></param>
        /// <param name="data"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Digest(string hashName, byte[] data);
        // AES-GCM
        /// <summary>
        /// Decrypt data using an AES-GCM key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="encryptedData"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Decrypt(PortableAESGCMKey key, byte[] encryptedData);
        /// <summary>
        /// Decrypt data using an AES-GCM key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="plainBytes"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Encrypt(PortableAESGCMKey key, byte[] plainBytes);
        /// <summary>
        /// Generate an AES-GCM key
        /// </summary>
        /// <param name="secret"></param>
        /// <param name="iterations"></param>
        /// <param name="hashName"></param>
        /// <param name="keySizeBytes"></param>
        /// <param name="tagSizeBytes"></param>
        /// <param name="nonceSizeBytes"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableAESGCMKey> GenerateAESGCMKey(byte[] secret, int iterations = 25000, string hashName = "SHA-256", int keySizeBytes = 32, int tagSizeBytes = 16, int nonceSizeBytes = 12, bool extractable = true);
        /// <summary>
        /// Generate an AES-GCM key
        /// </summary>
        /// <param name="secret"></param>
        /// <param name="salt"></param>
        /// <param name="iterations"></param>
        /// <param name="hashName"></param>
        /// <param name="keySizeBytes"></param>
        /// <param name="tagSizeBytes"></param>
        /// <param name="nonceSizeBytes"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableAESGCMKey> GenerateAESGCMKey(byte[] secret, byte[] salt, int iterations = 25000, string hashName = "SHA-256", int keySizeBytes = 32, int tagSizeBytes = 16, int nonceSizeBytes = 12, bool extractable = true);
        // AES-CBC
        /// <summary>
        /// Decrypt data using an AES-CBC key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="encryptedData"></param>
        /// <param name="padding"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Decrypt(PortableAESCBCKey key, byte[] encryptedData, AESCBCPadding padding = AESCBCPadding.PKCS7);
        /// <summary>
        /// Decrypt data using an AES-CBC key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="encryptedData"></param>
        /// <param name="iv"></param>
        /// <param name="padding"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Decrypt(PortableAESCBCKey key, byte[] encryptedData, byte[] iv, AESCBCPadding padding = AESCBCPadding.PKCS7);
        /// <summary>
        /// Encrypt data using an AES-CBC key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="plainBytes"></param>
        /// <param name="iv"></param>
        /// <param name="prependIV"></param>
        /// <param name="padding"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Encrypt(PortableAESCBCKey key, byte[] plainBytes, byte[] iv, bool prependIV = false, AESCBCPadding padding = AESCBCPadding.PKCS7);
        /// <summary>
        /// Encrypt data using an AES-CBC key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="plainBytes"></param>
        /// <param name="prependIV"></param>
        /// <param name="padding"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Encrypt(PortableAESCBCKey key, byte[] plainBytes, bool prependIV = true, AESCBCPadding padding = AESCBCPadding.PKCS7);
        /// <summary>
        /// Generate an AES-CBC key
        /// </summary>
        /// <param name="keySize"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableAESCBCKey> GenerateAESCBCKey(int keySize, bool extractable = true);
        /// <summary>
        /// Import an AES-CBC key
        /// </summary>
        /// <param name="rawKey"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableAESCBCKey> ImportAESCBCKey(byte[] rawKey, bool extractable = true);
        /// <summary>
        /// Export an AES-CBC key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportAESCBCKey(PortableAESCBCKey key);
        // ECDH
        /// <summary>
        /// Derive bits from an ECDH key
        /// </summary>
        /// <param name="localPartyKey"></param>
        /// <param name="otherPartyKey"></param>
        /// <returns></returns>
        public abstract Task<byte[]> DeriveBits(PortableECDHKey localPartyKey, PortableECDHKey otherPartyKey);
        /// <summary>
        /// Derive bits from an ECDH key
        /// </summary>
        /// <param name="localPartyKey"></param>
        /// <param name="otherPartyKey"></param>
        /// <param name="bitLength"></param>
        /// <returns></returns>
        public abstract Task<byte[]> DeriveBits(PortableECDHKey localPartyKey, PortableECDHKey otherPartyKey, int bitLength);
        /// <summary>
        /// Export an ECDH private key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPrivateKeyPkcs8(PortableECDHKey key);
        /// <summary>
        /// Export an ECDH public key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPublicKeySpki(PortableECDHKey key);
        /// <summary>
        /// Generate an ECDH key
        /// </summary>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDHKey> GenerateECDHKey(string namedCurve = "P-521", bool extractable = true);
        /// <summary>
        /// Import an ECDH key
        /// </summary>
        /// <param name="publicKeySpki"></param>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDHKey> ImportECDHKey(byte[] publicKeySpki, string namedCurve = "P-521", bool extractable = true);
        /// <summary>
        /// Import an ECDH key
        /// </summary>
        /// <param name="publicKeySpki"></param>
        /// <param name="privateKeyPkcs8"></param>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDHKey> ImportECDHKey(byte[] publicKeySpki, byte[] privateKeyPkcs8, string namedCurve = "P-521", bool extractable = true);
        // ECDSA
        /// <summary>
        /// Export an ECDSA private key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPrivateKeyPkcs8(PortableECDSAKey key);
        /// <summary>
        /// Export an ECDSA public key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPublicKeySpki(PortableECDSAKey key);
        /// <summary>
        /// Generate an ECDSA key
        /// </summary>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDSAKey> GenerateECDSAKey(string namedCurve = "P-521", bool extractable = true);
        /// <summary>
        /// Import an ECDSA key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDSAKey> ImportECDSAKey(byte[] publicKeySpkiData, string namedCurve = "P-521", bool extractable = true);
        /// <summary>
        /// Import an ECDSA key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="privateKeyPkcs8Data"></param>
        /// <param name="namedCurve"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableECDSAKey> ImportECDSAKey(byte[] publicKeySpkiData, byte[] privateKeyPkcs8Data, string namedCurve = "P-521", bool extractable = true);
        /// <summary>
        /// Sign a message
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <param name="hashName"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Sign(PortableECDSAKey key, byte[] data, string hashName = "SHA-512");
        /// <summary>
        /// Verify a signature
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <param name="signature"></param>
        /// <param name="hashName"></param>
        /// <returns></returns>
        public abstract Task<bool> Verify(PortableECDSAKey key, byte[] data, byte[] signature, string hashName = "SHA-512");
        // Ed25519
        /// <summary>
        /// Generate an Ed25519 key pair
        /// </summary>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableEd25519Key> GenerateEd25519Key(bool extractable = true);
        /// <summary>
        /// Import an Ed25519 public key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, bool extractable = true);
        /// <summary>
        /// Import an Ed25519 public and private key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="privateKeyPkcs8Data"></param>
        /// <param name="extractable"></param>
        /// <returns></returns>
        public abstract Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, byte[] privateKeyPkcs8Data, bool extractable = true);
        /// <summary>
        /// Export an Ed25519 public key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPublicKeySpki(PortableEd25519Key key);
        /// <summary>
        /// Export an Ed25519 private key
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public abstract Task<byte[]> ExportPrivateKeyPkcs8(PortableEd25519Key key);
        /// <summary>
        /// Sign data using an Ed25519 key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <returns></returns>
        public abstract Task<byte[]> Sign(PortableEd25519Key key, byte[] data);
        /// <summary>
        /// Verify an Ed25519 signature
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <param name="signature"></param>
        /// <returns></returns>
        public abstract Task<bool> Verify(PortableEd25519Key key, byte[] data, byte[] signature);
        // Key persistence
        /// <summary>
        /// Saves an Ed25519 key in this platform's key store under <paramref name="name"/>, replacing any key saved under that
        /// name, so <see cref="LoadEd25519KeyAsync(string)"/> can return it after a restart. The write is atomic: a reader sees
        /// the old key or the new one, never a partial one.<br/>
        /// Browser (<see cref="BrowserWASMCrypto"/>): a WebCrypto key is stored as its CryptoKey objects by structured clone in
        /// IndexedDB (database "SpawnDev.SpawnJS.Cryptography.Keys", store "ed25519"); it is never exported, so a key created
        /// with extractable: false is still non-extractable when loaded. A managed-fallback key (no WebCrypto Ed25519 in this
        /// browser) is stored as its SPKI and PKCS#8 bytes, which only an extractable key allows: a non-extractable managed key
        /// is refused with InvalidOperationException.<br/>
        /// Desktop (<see cref="DotNetCrypto"/>): a per-user file under <see cref="DotNetCrypto.KeyStoreDirectory"/>, encrypted with
        /// DPAPI (CurrentUser) on Windows and owner-only (0600) on Linux and macOS. Non-extractable keys are stored too: the
        /// bytes go only to the library's own store, never to the caller, and the loaded key is again non-extractable.<br/>
        /// A public-only key (<see cref="PortableEd25519Key.HasPrivateKey"/> false) can be saved, for example to pin a peer's key.
        /// See the README section "Key persistence" for the security model of each platform.
        /// </summary>
        /// <param name="key">The key to save.</param>
        /// <param name="name">1 to 100 characters from A-Z, a-z, 0-9, '.', '_' and '-', not starting with '.'. Names are
        /// case-sensitive on every platform.</param>
        /// <exception cref="ArgumentException">The name is invalid, or the key does not belong to this platform.</exception>
        /// <exception cref="InvalidOperationException">Browser only: the key is a non-extractable managed-fallback key, which
        /// the browser cannot store without writing its private key bytes where any script on the origin can read them.</exception>
        public abstract Task SaveEd25519KeyAsync(PortableEd25519Key key, string name);
        /// <summary>
        /// Loads the Ed25519 key saved under <paramref name="name"/> by <see cref="SaveEd25519KeyAsync(PortableEd25519Key, string)"/>,
        /// with the extractability and the private / public-only state it was saved with. Returns null when no key is saved
        /// under that name. The caller owns (and disposes) the returned key.
        /// </summary>
        /// <param name="name">The name the key was saved under (see <see cref="SaveEd25519KeyAsync(PortableEd25519Key, string)"/>).</param>
        /// <exception cref="ArgumentException">The name is invalid.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The stored key is corrupt, was not written by
        /// this library, or (desktop) cannot be decrypted by this user.</exception>
        public abstract Task<PortableEd25519Key?> LoadEd25519KeyAsync(string name);
        /// <summary>
        /// Deletes the key saved under <paramref name="name"/>. Returns true when a key was deleted, false when none was saved
        /// under that name.
        /// </summary>
        /// <param name="name">The name the key was saved under.</param>
        /// <exception cref="ArgumentException">The name is invalid.</exception>
        public abstract Task<bool> DeleteKeyAsync(string name);
        /// <summary>The longest key name <see cref="SaveEd25519KeyAsync(PortableEd25519Key, string)"/> accepts.</summary>
        public const int MaxKeyNameLength = 100;
        /// <summary>
        /// Throws ArgumentException unless <paramref name="name"/> is a valid key store name: 1 to <see cref="MaxKeyNameLength"/>
        /// characters from A-Z, a-z, 0-9, '.', '_' and '-', not starting with '.'. The same rule on every platform, so a name
        /// that works in the browser works on desktop (where it becomes part of a file name).
        /// </summary>
        protected static void ValidateKeyName(string name)
        {
            if (name == null) throw new ArgumentNullException(nameof(name));
            if (name.Length == 0 || name.Length > MaxKeyNameLength)
                throw new ArgumentException($"A key name must be 1 to {MaxKeyNameLength} characters long (got {name.Length}).", nameof(name));
            if (name[0] == '.') throw new ArgumentException("A key name must not start with '.'.", nameof(name));
            foreach (var c in name)
            {
                if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '_' or '-'))
                    throw new ArgumentException($"A key name may contain only A-Z, a-z, 0-9, '.', '_' and '-' (found '{c}' (U+{(int)c:X4})).", nameof(name));
            }
        }
        // Random
        /// <summary>
        /// Generate a random byte array
        /// </summary>
        /// <param name="length"></param>
        /// <returns></returns>
        public abstract byte[] RandomBytes(int length);
        /// <summary>
        /// Fill a byte array with random bytes
        /// </summary>
        /// <param name="data"></param>
        public abstract void RandomBytesFill(byte[] data);
        /// <summary>
        /// Fill a Span with random bytes
        /// </summary>
        /// <param name="data"></param>
        public abstract void RandomBytesFill(Span<byte> data);

        /// <summary>
        /// AES-CBC block size
        /// </summary>
        public const int AES_CBC_BLOCK_SIZE = 16;

        /// <summary>
        /// EC named curves
        /// </summary>
        public static class Algorithm
        {
            /// <summary>
            /// ECDSA
            /// </summary>
            public const string ECDSA = "ECDSA";
            /// <summary>
            /// ECDH
            /// </summary>
            public const string ECDH = "ECDH";
            /// <summary>
            /// AES-GCM
            /// </summary>
            public const string AESGCM = "AES-GCM";
            /// <summary>
            /// AES-CBC
            /// </summary>
            public const string AESCBC = "AES-CBC";
            /// <summary>
            /// Ed25519 (EdDSA)
            /// </summary>
            public const string Ed25519 = "Ed25519";
        }
        /// <summary>
        /// EC named curves
        /// </summary>
        public static class NamedCurve
        {
            /// <summary>
            /// P-521
            /// </summary>
            public const string P521 = "P-521";
            /// <summary>
            /// P-384
            /// </summary>
            public const string P384 = "P-384";
            /// <summary>
            /// P-256
            /// </summary>
            public const string P256 = "P-256";
        }
        /// <summary>
        /// Hash names
        /// </summary>
        public static class HashName
        {
            /// <summary>
            /// SHA-1 is deprecated. Do not use in cryptographic applications.
            /// </summary>
            public const string SHA1 = "SHA-1";
            /// <summary>
            /// SHA-256
            /// </summary>
            public const string SHA256 = "SHA-256";
            /// <summary>
            /// SHA-384
            /// </summary>
            public const string SHA384 = "SHA-384";
            /// <summary>
            /// SHA-512
            /// </summary>
            public const string SHA512 = "SHA-512";
        }
        /// <summary>
        /// Hash name to HashAlgorithmName
        /// </summary>
        /// <param name="hashName"></param>
        /// <returns></returns>
        /// <exception cref="NotImplementedException"></exception>
        protected static HashAlgorithmName HashNameToHashAlgorithmName(string hashName)
        {
            return hashName switch
            {
                HashName.SHA512 => HashAlgorithmName.SHA512,
                HashName.SHA384 => HashAlgorithmName.SHA384,
                HashName.SHA256 => HashAlgorithmName.SHA256,
                _ => throw new NotImplementedException($"HashName not implemented {hashName}")
            };
        }
        /// <summary>
        /// Named curve to ECCurve
        /// </summary>
        /// <param name="namedCurve"></param>
        /// <returns></returns>
        /// <exception cref="NotImplementedException"></exception>
        protected static ECCurve NamedCurveToECCurve(string namedCurve)
        {
            return namedCurve switch
            {
                NamedCurve.P521 => ECCurve.NamedCurves.nistP521,
                NamedCurve.P384 => ECCurve.NamedCurves.nistP384,
                NamedCurve.P256 => ECCurve.NamedCurves.nistP256,
                _ => throw new NotImplementedException($"NamedCurve not implemented {namedCurve}")
            };
        }
        /// <summary>
        /// Named curve bit length
        /// </summary>
        /// <param name="namedCurve"></param>
        /// <param name="compatibilityMode"></param>
        /// <returns></returns>
        /// <exception cref="NotImplementedException"></exception>
        protected static int NamedCurveBitLength(string namedCurve, bool compatibilityMode = false)
        {
            return namedCurve switch
            {
                NamedCurve.P521 => compatibilityMode ? 512 : 521,
                NamedCurve.P384 => 384,
                NamedCurve.P256 => 256,
                _ => throw new NotImplementedException()
            };
        }
    }
}