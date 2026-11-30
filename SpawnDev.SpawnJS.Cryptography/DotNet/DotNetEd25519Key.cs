
namespace SpawnDev.SpawnJS.Cryptography.DotNet
{
    /// <summary>
    /// DotNet platform Ed25519 key. Wraps a 32-byte seed and 32-byte public key.
    /// Uses Ed25519Managed (pure C# RFC 8032 implementation).
    /// </summary>
    /// <remarks>
    /// In a browser, <see cref="BrowserWASMCrypto"/> returns this type only when the browser has no WebCrypto Ed25519
    /// (<see cref="BrowserWASMCrypto.IsWebCryptoEd25519SupportedAsync"/>). The seed then lives in WASM (.NET) memory and
    /// extractable: false is enforced by this library's export refusal, not by the browser.
    /// </remarks>
    public class DotNetEd25519Key : PortableEd25519Key
    {
        /// <summary>32-byte private key seed (null if public-only)</summary>
        internal byte[]? Seed { get; }
        /// <summary>32-byte public key</summary>
        internal byte[] PublicKeyBytes { get; }
        /// <summary>True when the key holds its 32-byte private seed; false for a public-only key.</summary>
        public override bool HasPrivateKey => Seed != null;
        /// <summary>A key pair (seed + public key) with the given extractability (see <see cref="PortableKey.Extractable"/>).</summary>
        /// <param name="seed">32-byte private key seed</param>
        /// <param name="publicKey">32-byte public key</param>
        /// <param name="extractable">false = the private key can never be exported.</param>
        public DotNetEd25519Key(byte[] seed, byte[] publicKey, bool extractable) : this(seed, publicKey) { Extractable = extractable; }
        /// <summary>
        /// Create a key pair (seed + public key), extractable
        /// </summary>
        /// <param name="seed">32-byte private key seed</param>
        /// <param name="publicKey">32-byte public key</param>
        public DotNetEd25519Key(byte[] seed, byte[] publicKey)
        {
            Seed = seed;
            PublicKeyBytes = publicKey;
        }
        /// <summary>
        /// Create a public-only key
        /// </summary>
        public DotNetEd25519Key(byte[] publicKey)
        {
            PublicKeyBytes = publicKey;
        }
        /// <summary>
        /// Dispose instance resources
        /// </summary>
        protected override void Dispose(bool disposing)
        {
            if (disposing && Seed != null)
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(Seed);
        }
    }
}
