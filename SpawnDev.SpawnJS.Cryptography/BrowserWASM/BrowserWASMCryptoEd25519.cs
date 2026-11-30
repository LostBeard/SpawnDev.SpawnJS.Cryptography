
using SpawnDev.SpawnJS.Cryptography.BrowserWASM;
using SpawnDev.SpawnJS.Cryptography.DotNet;
using SpawnDev.SpawnJS.JSObjects;
using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography
{
    public partial class BrowserWASMCrypto
    {
        /// <summary>
        /// The one-time WebCrypto Ed25519 support probe, shared by every instance in this runtime (it answers a question about
        /// the browser, not about an instance). Only <see cref="ProbeWebCryptoEd25519"/> decides it. An Ed25519 OPERATION never
        /// changes it: before this, every Generate/Import wrapped WebCrypto in <c>catch { supported = false; }</c>, so one
        /// malformed public key from a remote peer switched the whole process to the managed fallback for good, and every
        /// device key generated after that (extractable: false included) was a managed key whose seed sits in WASM memory.
        /// </summary>
        private static Task<bool>? _webCryptoEd25519Probe;

        /// <summary>
        /// Test hook (internal): when true, this instance acts as if the browser had no WebCrypto Ed25519, so the managed
        /// fallback can be tested end to end in a browser that has it. Never set by the library.
        /// </summary>
        internal bool ForceManagedEd25519ForTesting { get; set; }

        /// <summary>
        /// Returns true when this browser's WebCrypto (SubtleCrypto) supports Ed25519, decided once per runtime by an explicit
        /// probe (a throwaway non-extractable generateKey), never by the failure of a real operation.<br/>
        /// When true, every Ed25519 Generate/Import on this instance returns a <see cref="BrowserWASMEd25519Key"/> (a
        /// WebCrypto CryptoKey; with extractable: false the browser itself keeps the private key out of reach) and a WebCrypto
        /// error, such as a malformed key, is thrown to the caller.<br/>
        /// When false, Ed25519 keys are managed <see cref="DotNetEd25519Key"/>s (pure C# RFC 8032); see
        /// <see cref="GenerateEd25519Key(bool)"/> for what that means for extractable: false.
        /// </summary>
        /// <exception cref="JSException">The probe failed with something other than NotSupportedError. Nothing is cached, so
        /// the next call probes again.</exception>
        public Task<bool> IsWebCryptoEd25519SupportedAsync()
        {
            if (ForceManagedEd25519ForTesting) return Task.FromResult(false);
            var probe = Volatile.Read(ref _webCryptoEd25519Probe);
            if (probe != null && !probe.IsFaulted && !probe.IsCanceled) return probe;
            // First call (or the last probe failed unexpectedly): start one. Concurrent first calls share whichever probe
            // lands in the field first; a losing probe only generated a throwaway key.
            var fresh = ProbeWebCryptoEd25519();
            var prior = Interlocked.CompareExchange(ref _webCryptoEd25519Probe, fresh, probe);
            return prior == probe ? fresh : prior!;
        }

        /// <summary>
        /// Generates a throwaway non-extractable Ed25519 key pair with fixed, valid parameters. Nothing a caller or a peer
        /// sends reaches it, so its result is a fact about the browser: NotSupportedError (the WebCrypto answer for an unknown
        /// algorithm in Chromium, Firefox and WebKit) or no crypto.subtle at all (an insecure context) means unsupported.
        /// Any other failure is not evidence of no support, so it is thrown and not cached.
        /// </summary>
        private async Task<bool> ProbeWebCryptoEd25519()
        {
            var subtle = SubtleCrypto;
            if (subtle == null) return false;
            try
            {
                using var keyPair = await subtle.GenerateKey<CryptoKeyPair>(new EcKeyGenParams { Name = Algorithm.Ed25519 }, false, new string[] { "sign", "verify" });
                return true;
            }
            catch (JSException ex) when (ex.Name == "NotSupportedError")
            {
                return false;
            }
        }

        /// <summary>
        /// Imports an Ed25519 SPKI or PKCS8 into WebCrypto. The bytes are first checked against the RFC 8410 encoding by the
        /// same validator desktop and the managed fallback use (identical CryptographicException and message), because
        /// WebCrypto alone is not enough: Firefox 144 imports an SPKI or PKCS8 carrying the X25519 OID as an Ed25519 key.
        /// Any WebCrypto error on bytes that pass the validator propagates unchanged.
        /// </summary>
        private Task<CryptoKey> ImportEd25519CryptoKey(string format, byte[] keyData, bool extractable, string[] keyUsages)
        {
            if (format == "spki") Ed25519Managed.ValidateSpki(keyData);
            else Ed25519Managed.ValidatePkcs8(keyData);
            return SubtleCrypto!.ImportKey<CryptoKey>(format, keyData, Algorithm.Ed25519, extractable, keyUsages);
        }

        /// <summary>
        /// Generate a new Ed25519 key pair.
        /// </summary>
        /// <param name="extractable">false = the private key can never be exported.</param>
        /// <returns>A <see cref="BrowserWASMEd25519Key"/> when the browser supports WebCrypto Ed25519
        /// (<see cref="IsWebCryptoEd25519SupportedAsync"/>), otherwise a managed <see cref="DotNetEd25519Key"/>.</returns>
        /// <remarks>
        /// When the browser has no WebCrypto Ed25519 the key is a managed key: its 32-byte seed lives in WASM (.NET) memory,
        /// and extractable: false is enforced by this library's export refusal
        /// (<see cref="ExportPrivateKeyPkcs8(PortableEd25519Key)"/> throws InvalidOperationException), NOT by the browser.
        /// Code in the same runtime that can read .NET memory can read that seed. When the browser supports WebCrypto
        /// Ed25519 the key is always a WebCrypto CryptoKey and the browser enforces extractable: false. To know which you
        /// got, test <c>key is BrowserWASMEd25519Key</c> (or call <see cref="IsWebCryptoEd25519SupportedAsync"/> first).
        /// The choice is made once per runtime by an explicit probe and never changes because an operation failed.
        /// </remarks>
        public override async Task<PortableEd25519Key> GenerateEd25519Key(bool extractable = true)
        {
            if (await IsWebCryptoEd25519SupportedAsync())
            {
                var keyUsages = new string[] { "sign", "verify" };
                var key = await SubtleCrypto!.GenerateKey<CryptoKeyPair>(new EcKeyGenParams { Name = Algorithm.Ed25519 }, extractable, keyUsages);
                return new BrowserWASMEd25519Key(key);
            }
            var (publicKey, seed) = Ed25519Managed.GenerateKeyPair();
            return new DotNetEd25519Key(seed, publicKey, extractable);
        }
        /// <summary>
        /// Exports the public key in Spki format
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public override async Task<byte[]> ExportPublicKeySpki(PortableEd25519Key key)
        {
            if (key is BrowserWASMEd25519Key keyJS)
            {
                using var publicKey = keyJS.Key.PublicKey;
                using var arrayBuffer = await SubtleCrypto!.ExportKeySpki(publicKey!);
                return arrayBuffer.ReadBytes();
            }
            if (key is DotNetEd25519Key keyNet)
                return Ed25519Managed.EncodeSpki(keyNet.PublicKeyBytes);
            throw new NotImplementedException();
        }
        /// <summary>
        /// Exports the private key in Pkcs8 format
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        public override async Task<byte[]> ExportPrivateKeyPkcs8(PortableEd25519Key key)
        {
            if (key is BrowserWASMEd25519Key keyJS)
            {
                using var privateKey = keyJS.Key.PrivateKey;
                // same order as desktop and the managed fallback: a public-only key says so, then extractability
                if (privateKey == null) throw new InvalidOperationException("Key does not contain a private key");
                keyJS.EnsureExtractable("private key");
                using var arrayBuffer = await SubtleCrypto!.ExportKeyPkcs8(privateKey);
                return arrayBuffer.ReadBytes();
            }
            if (key is DotNetEd25519Key keyNet)
            {
                if (keyNet.Seed == null) throw new InvalidOperationException("Key does not contain a private key");
                keyNet.EnsureExtractable("private key");
                return Ed25519Managed.EncodePkcs8(keyNet.Seed);
            }
            throw new NotImplementedException();
        }
        /// <summary>
        /// Import an Ed25519 public key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="extractable"></param>
        /// <returns>A <see cref="BrowserWASMEd25519Key"/> when the browser supports WebCrypto Ed25519, otherwise a managed
        /// <see cref="DotNetEd25519Key"/> (see <see cref="GenerateEd25519Key(bool)"/>).</returns>
        /// <exception cref="CryptographicException">The SPKI is malformed (on every platform).</exception>
        public override async Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, bool extractable = true)
        {
            if (await IsWebCryptoEd25519SupportedAsync())
            {
                var publicKey = await ImportEd25519CryptoKey("spki", publicKeySpkiData, extractable, new string[] { "verify" });
                return new BrowserWASMEd25519Key(new CryptoKeyPair { PublicKey = publicKey });
            }
            var pubBytes = Ed25519Managed.DecodeSpki(publicKeySpkiData);
            return new DotNetEd25519Key(pubBytes);
        }
        /// <summary>
        /// Import an Ed25519 public and private key
        /// </summary>
        /// <param name="publicKeySpkiData"></param>
        /// <param name="privateKeyPkcs8Data"></param>
        /// <param name="extractable">false = the private key can never be exported.</param>
        /// <returns>A <see cref="BrowserWASMEd25519Key"/> when the browser supports WebCrypto Ed25519, otherwise a managed
        /// <see cref="DotNetEd25519Key"/>.</returns>
        /// <remarks>
        /// When the browser has no WebCrypto Ed25519 the key is a managed key: extractable: false is enforced by this library's
        /// export refusal, not by the browser (see <see cref="GenerateEd25519Key(bool)"/>).
        /// </remarks>
        /// <exception cref="CryptographicException">The SPKI or PKCS8 is malformed (on every platform).</exception>
        public override async Task<PortableEd25519Key> ImportEd25519Key(byte[] publicKeySpkiData, byte[] privateKeyPkcs8Data, bool extractable = true)
        {
            if (await IsWebCryptoEd25519SupportedAsync())
            {
                var privateKey = await ImportEd25519CryptoKey("pkcs8", privateKeyPkcs8Data, extractable, new string[] { "sign" });
                CryptoKey publicKey;
                try
                {
                    publicKey = await ImportEd25519CryptoKey("spki", publicKeySpkiData, extractable, new string[] { "verify" });
                }
                catch
                {
                    // release the private CryptoKey's JS reference; the exception itself propagates
                    privateKey.Dispose();
                    throw;
                }
                return new BrowserWASMEd25519Key(new CryptoKeyPair { PublicKey = publicKey, PrivateKey = privateKey });
            }
            var pubBytes = Ed25519Managed.DecodeSpki(publicKeySpkiData);
            var seed = Ed25519Managed.DecodePkcs8(privateKeyPkcs8Data);
            return new DotNetEd25519Key(seed, pubBytes, extractable);
        }
        /// <summary>
        /// Sign data using an Ed25519 key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <returns></returns>
        public override async Task<byte[]> Sign(PortableEd25519Key key, byte[] data)
        {
            if (key is BrowserWASMEd25519Key keyJS)
            {
                using var privateKey = keyJS.Key.PrivateKey;
                if (privateKey == null) throw new InvalidOperationException("Key does not contain a private key");
                using var signature = await SubtleCrypto!.Sign(Algorithm.Ed25519, privateKey, data);
                return signature.ReadBytes();
            }
            if (key is DotNetEd25519Key keyNet)
            {
                if (keyNet.Seed == null) throw new InvalidOperationException("Key does not contain a private key");
                return Ed25519Managed.Sign(keyNet.Seed, data);
            }
            throw new NotImplementedException();
        }
        /// <summary>
        /// Verify an Ed25519 signature
        /// </summary>
        /// <param name="key"></param>
        /// <param name="data"></param>
        /// <param name="signature"></param>
        /// <returns></returns>
        public override async Task<bool> Verify(PortableEd25519Key key, byte[] data, byte[] signature)
        {
            if (key is BrowserWASMEd25519Key keyJS)
            {
                using var publicKey = keyJS.Key.PublicKey;
                if (publicKey == null) throw new InvalidOperationException("Key does not contain a public key");
                using var signatureUint8Array = new Uint8Array(signature);
                using var signatureArrayBuffer = signatureUint8Array.Buffer;
                return await SubtleCrypto!.Verify(Algorithm.Ed25519, publicKey, signatureArrayBuffer, data);
            }
            if (key is DotNetEd25519Key keyNet)
                return Ed25519Managed.Verify(keyNet.PublicKeyBytes, data, signature);
            throw new NotImplementedException();
        }
    }
}
