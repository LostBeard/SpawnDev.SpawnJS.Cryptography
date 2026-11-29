using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using SpawnDev.SpawnJS.Cryptography;

namespace BrowserWasmDemo.Shared
{
    /// <summary>One export attempt: whether it exported, and if not, how it refused.</summary>
    public class ExportAttempt
    {
        public string Case { get; set; } = "";
        public bool ExpectExported { get; set; }
        public bool Exported { get; set; }
        public string? ExceptionType { get; set; }
        public string? Message { get; set; }
        public string? ExpectedMessage { get; set; }
    }

    /// <summary>
    /// Tries every secret export (AES-CBC raw, and PKCS#8 for ECDH, ECDSA and Ed25519) on keys GENERATED non-extractable and on
    /// keys IMPORTED non-extractable, plus an extractable control of each type. This one file is compiled into the browser demo
    /// (BrowserWASMCrypto) and the test server (DotNetCrypto), so both platforms run the identical probe and the
    /// CrossPlatform_NonExtractable_* test compares the results. Before this, DotNetCrypto ignored <c>extractable</c> and exported.
    /// </summary>
    public static class NonExtractableProbe
    {
        public static async Task<List<ExportAttempt>> RunAsync(IPortableCrypto c)
        {
            var results = new List<ExportAttempt>();
            async Task Try(string name, bool expectExported, string? expectedMessage, Func<Task<byte[]>> export)
            {
                var a = new ExportAttempt { Case = name, ExpectExported = expectExported, ExpectedMessage = expectedMessage };
                try { a.Exported = (await export()).Length > 0; }
                catch (Exception ex) { a.ExceptionType = ex.GetType().FullName; a.Message = ex.Message; }
                results.Add(a);
            }
            string Refusal(string alg, string what) => PortableKey.NotExtractableMessage(alg, what);

            // AES-CBC
            using (var k = await c.GenerateAESCBCKey(256, false)) await Try("AES-CBC generated non-extractable", false, Refusal("AES-CBC", "secret key"), () => c.ExportAESCBCKey(k));
            using (var src = await c.GenerateAESCBCKey(256, true))
            {
                await Try("AES-CBC generated extractable (control)", true, null, () => c.ExportAESCBCKey(src));
                var raw = await c.ExportAESCBCKey(src);
                using var k = await c.ImportAESCBCKey(raw, false);
                await Try("AES-CBC imported non-extractable", false, Refusal("AES-CBC", "secret key"), () => c.ExportAESCBCKey(k));
            }
            // ECDH
            using (var k = await c.GenerateECDHKey("P-256", false)) await Try("ECDH generated non-extractable", false, Refusal("ECDH", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            using (var src = await c.GenerateECDHKey("P-256", true))
            {
                await Try("ECDH generated extractable (control)", true, null, () => c.ExportPrivateKeyPkcs8(src));
                var pub = await c.ExportPublicKeySpki(src); var priv = await c.ExportPrivateKeyPkcs8(src);
                using var k = await c.ImportECDHKey(pub, priv, "P-256", false);
                await Try("ECDH imported non-extractable", false, Refusal("ECDH", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            }
            // ECDSA
            using (var k = await c.GenerateECDSAKey("P-256", false)) await Try("ECDSA generated non-extractable", false, Refusal("ECDSA", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            using (var src = await c.GenerateECDSAKey("P-256", true))
            {
                await Try("ECDSA generated extractable (control)", true, null, () => c.ExportPrivateKeyPkcs8(src));
                var pub = await c.ExportPublicKeySpki(src); var priv = await c.ExportPrivateKeyPkcs8(src);
                using var k = await c.ImportECDSAKey(pub, priv, "P-256", false);
                await Try("ECDSA imported non-extractable", false, Refusal("ECDSA", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            }
            // Ed25519
            using (var k = await c.GenerateEd25519Key(false)) await Try("Ed25519 generated non-extractable", false, Refusal("Ed25519", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            using (var src = await c.GenerateEd25519Key(true))
            {
                await Try("Ed25519 generated extractable (control)", true, null, () => c.ExportPrivateKeyPkcs8(src));
                var pub = await c.ExportPublicKeySpki(src); var priv = await c.ExportPrivateKeyPkcs8(src);
                using var k = await c.ImportEd25519Key(pub, priv, false);
                await Try("Ed25519 imported non-extractable", false, Refusal("Ed25519", "private key"), () => c.ExportPrivateKeyPkcs8(k));
            }
            return results;
        }
    }
}
