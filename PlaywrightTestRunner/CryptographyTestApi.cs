using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.SpawnJS.Cryptography.DotNet;
using System.Security.Cryptography;
using System.Text;

namespace PlaywrightTestRunner
{
    /// <summary>
    /// The .NET half of the browser's CrossPlatform_* tests (BrowserWasmDemo/Pages/WasmUnitTests.razor).
    /// Every endpoint runs DotNetCrypto, so a passing test proves keys, signatures, hashes and ciphertext
    /// interoperate between BrowserWASMCrypto (SubtleCrypto via SpawnJS) and System.Security.Cryptography.
    /// Served by <see cref="StaticFileServer"/> on the same origin as the WASM app.
    /// </summary>
    internal static class CryptographyTestApi
    {
        public static void MapCryptographyTestApi(this WebApplication app)
        {
            var crypto = new DotNetCrypto();
            // one long-lived server key of each kind, like a real server identity
            var serverKeys = new Lazy<Task<(PortableECDSAKey Ecdsa, PortableECDHKey Ecdh, PortableEd25519Key Ed25519)>>(async () =>
                (await crypto.GenerateECDSAKey(), await crypto.GenerateECDHKey(), await crypto.GenerateEd25519Key()));

            var api = app.MapGroup("/api/CryptographyTest");

            api.MapGet("/ecdh", async () =>
                await crypto.ExportPublicKeySpki((await serverKeys.Value).Ecdh));

            api.MapPost("/GetSharedSecret", async (GetSharedSecretArgs args) =>
            {
                using var browsersECDHKey = await crypto.ImportECDHKey(Convert.FromBase64String(args.SenderECDHPublicKeyB64));
                return await crypto.DeriveBits((await serverKeys.Value).Ecdh, browsersECDHKey);
            });

            api.MapPost("/SignData", async ([FromBody] byte[] data) =>
            {
                var key = (await serverKeys.Value).Ecdsa;
                return new CrossPlatformSignResult { Signature = await crypto.Sign(key, data, "SHA-512"), PublicKeySpki = await crypto.ExportPublicKeySpki(key) };
            });

            api.MapPost("/VerifySignature", async (CrossPlatformVerifyArgs args) =>
            {
                using var browserKey = await crypto.ImportECDSAKey(args.PublicKeySpki);
                return await crypto.Verify(browserKey, args.Data, args.Signature, "SHA-512");
            });

            api.MapPost("/Digest", async (CrossPlatformDigestArgs args) => await crypto.Digest(args.HashName, args.Data));

            api.MapPost("/AesGcmEncrypt", async (CrossPlatformAesGcmArgs args) =>
            {
                using var key = await crypto.GenerateAESGCMKey(args.Secret);
                return await crypto.Encrypt(key, args.Data);
            });

            api.MapPost("/AesGcmDecrypt", async (CrossPlatformAesGcmArgs args) =>
            {
                using var key = await crypto.GenerateAESGCMKey(args.Secret);
                return await crypto.Decrypt(key, args.Data);
            });

            api.MapPost("/AesCbcEncrypt", async (CrossPlatformAesCbcArgs args) =>
            {
                using var key = await crypto.ImportAESCBCKey(args.RawKey);
                return await crypto.Encrypt(key, args.Data);
            });

            api.MapPost("/AesCbcDecrypt", async (CrossPlatformAesCbcArgs args) =>
            {
                using var key = await crypto.ImportAESCBCKey(args.RawKey);
                return await crypto.Decrypt(key, args.Data);
            });

            api.MapPost("/Ed25519Sign", async ([FromBody] byte[] data) =>
            {
                var key = (await serverKeys.Value).Ed25519;
                return new CrossPlatformSignResult { Signature = await crypto.Sign(key, data), PublicKeySpki = await crypto.ExportPublicKeySpki(key) };
            });

            api.MapPost("/Ed25519Verify", async (CrossPlatformVerifyArgs args) =>
            {
                using var browserKey = await crypto.ImportEd25519Key(args.PublicKeySpki);
                return await crypto.Verify(browserKey, args.Data, args.Signature);
            });

            // DotNetCrypto's side of CrossPlatform_NonExtractable_SameRefusal: the identical probe the browser runs.
            api.MapGet("/NonExtractableProbe", async () => await BrowserWasmDemo.Shared.NonExtractableProbe.RunAsync(crypto));

            // DotNetCrypto's side of CrossPlatform_Ed25519_MalformedImport_Throws: the identical probe the browser runs.
            api.MapGet("/Ed25519MalformedImportProbe", async () => await BrowserWasmDemo.Shared.Ed25519MalformedImportProbe.RunAsync(crypto));

            // DotNetCrypto's side of CrossPlatform_KeyStore_SameContract: the identical key store probe the browser runs, on a
            // DotNetCrypto whose KeyStoreDirectory is a throwaway folder under this test project's bin (deleted after), so the
            // run never writes to the user's real key store.
            api.MapGet("/KeyStoreProbe", async () =>
            {
                var dir = NewKeyStoreTestDirectory();
                try
                {
                    var c = new DotNetCrypto { KeyStoreDirectory = dir };
                    return await BrowserWasmDemo.Shared.KeyStoreProbe.RunAsync(c, () => new DotNetCrypto { KeyStoreDirectory = dir }, "probe-");
                }
                finally
                {
                    Directory.Delete(dir, true);
                }
            });

            // Desktop-only checks of the saved key FILE (Desktop_KeyStore_FileIsProtected): returns the problems found (empty = pass).
            api.MapGet("/KeyStoreDesktopFileProbe", async () =>
            {
                var dir = NewKeyStoreTestDirectory();
                try
                {
                    return await KeyStoreDesktopFileProbe(dir);
                }
                finally
                {
                    Directory.Delete(dir, true);
                }
            });

            // KeyStore_Browser_SaveForPageReload posts the SPKI of the key it saved; KeyStore_Browser_LoadAfterPageReload (on the
            // next page load) reads it back. This server process is the witness: it is new for every run, so a key left in
            // IndexedDB by an earlier run cannot pass for one saved by this run.
            api.MapPost("/ReloadSpki", ([FromBody] byte[] spki) => { _reloadSpki = spki; return true; });
            api.MapGet("/ReloadSpki", () => _reloadSpki);
        }

        static byte[] _reloadSpki = Array.Empty<byte>();

        static string NewKeyStoreTestDirectory()
        {
            var dir = Path.Combine(AppContext.BaseDirectory, "keystore-test", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        /// <summary>
        /// The saved key file on this OS: where it is, that it is not the key in the clear (Windows: DPAPI; Linux / macOS:
        /// owner-only permissions), that it is bound to its name (Windows), that tampered and downgraded files are refused, and
        /// that no temporary file is left behind.
        /// </summary>
        static async Task<List<string>> KeyStoreDesktopFileProbe(string dir)
        {
            var problems = new List<string>();
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
            var expectedDefault = Path.Combine(localAppData, "SpawnDev.SpawnJS.Cryptography", "Keys");
            if (DotNetCrypto.DefaultKeyStoreDirectory != expectedDefault) problems.Add($"DefaultKeyStoreDirectory is '{DotNetCrypto.DefaultKeyStoreDirectory}', expected '{expectedDefault}'");
            if (new DotNetCrypto().KeyStoreDirectory != expectedDefault) problems.Add("a new DotNetCrypto does not default to DefaultKeyStoreDirectory");

            var c = new DotNetCrypto { KeyStoreDirectory = dir };
            const string name = "file-check";
            using var key = await c.GenerateEd25519Key(true);
            var pkcs8 = await c.ExportPrivateKeyPkcs8(key);
            var spki = await c.ExportPublicKeySpki(key);
            var seed = pkcs8[^32..];
            var publicKey = spki[^32..];
            await c.SaveEd25519KeyAsync(key, name);
            var path = c.Ed25519KeyFilePath(name);
            var expectedPath = Path.Combine(dir, "ed25519", Convert.ToHexString(Encoding.UTF8.GetBytes(name)) + ".key");
            if (path != expectedPath) problems.Add($"the key file is '{path}', expected '{expectedPath}'");
            if (!File.Exists(path)) { problems.Add("no key file after save"); return problems; }
            var file = File.ReadAllBytes(path);
            static bool Contains(byte[] hay, byte[] needle) => hay.AsSpan().IndexOf(needle) >= 0;
            if (file.Length < 6 || !file.AsSpan(0, 4).SequenceEqual("SJCK"u8) || file[4] != 1) problems.Add("the file does not start with the SJCK v1 header");
            var leftovers = Directory.GetFiles(Path.GetDirectoryName(path)!).Select(Path.GetFileName).Where(f => f != Path.GetFileName(path)).ToList();
            if (leftovers.Count > 0) problems.Add($"files left next to the key: {string.Join(", ", leftovers)}");

            if (OperatingSystem.IsWindows())
            {
                if (file[5] != 1) problems.Add($"protection byte {file[5]}, expected 1 (DPAPI CurrentUser)");
                if (Contains(file, pkcs8)) problems.Add("the file holds the PKCS#8 in the clear");
                if (Contains(file, seed)) problems.Add("the file holds the private seed in the clear");
                if (Contains(file, publicKey)) problems.Add("the file holds the public key in the clear (the whole payload should be DPAPI-encrypted)");
                var entropy = Encoding.UTF8.GetBytes("SpawnDev.SpawnJS.Cryptography/ed25519/" + name);
                // what the file holds IS the key, DPAPI-encrypted for this user with the name as entropy
                byte[]? plain = null;
                try
                {
                    plain = ProtectedData.Unprotect(file[6..], entropy, DataProtectionScope.CurrentUser);
                    if (!Contains(plain, pkcs8)) problems.Add("the DPAPI-decrypted payload does not hold the key's PKCS#8");
                }
                catch (CryptographicException ex) { problems.Add($"DPAPI could not decrypt the file with the name's entropy: {ex.Message}"); }
                // bound to its name: the same file under another name does not load
                File.Copy(path, c.Ed25519KeyFilePath("file-copy"));
                await ExpectLoadRefused(c, "file-copy", "a key file copied to another name LOADED (DPAPI entropy must bind it to its name)", problems);
                await c.DeleteKeyAsync("file-copy");
                // downgrade: a file that claims "no protection" (the plain payload) is refused on Windows
                if (plain != null)
                {
                    File.WriteAllBytes(c.Ed25519KeyFilePath("downgrade"), file[..5].Append((byte)0).Concat(plain).ToArray());
                    await ExpectLoadRefused(c, "downgrade", "an unprotected key file LOADED on Windows", problems);
                    await c.DeleteKeyAsync("downgrade");
                }
            }
            else
            {
                if (file[5] != 0) problems.Add($"protection byte {file[5]}, expected 0 (file permissions) off Windows");
                var mode = File.GetUnixFileMode(path);
                if (mode != (UnixFileMode.UserRead | UnixFileMode.UserWrite)) problems.Add($"the key file mode is {mode}, expected 0600");
                var dirMode = File.GetUnixFileMode(Path.GetDirectoryName(path)!);
                if (dirMode != (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute)) problems.Add($"the key folder mode is {dirMode}, expected 0700");
            }

            // tampering: one flipped byte in the body is refused, never loaded as some other key
            var tampered = (byte[])file.Clone();
            tampered[^1] ^= 0x01;
            File.WriteAllBytes(c.Ed25519KeyFilePath("tampered"), tampered);
            await ExpectLoadRefused(c, "tampered", "a tampered key file LOADED", problems);
            await c.DeleteKeyAsync("tampered");

            // the file loads in a fresh instance as the same key, and delete removes the file
            using (var loaded = await new DotNetCrypto { KeyStoreDirectory = dir }.LoadEd25519KeyAsync(name))
            {
                if (loaded == null) problems.Add("the saved key did not load");
                else
                {
                    var loadedPkcs8 = await c.ExportPrivateKeyPkcs8(loaded);
                    if (!loadedPkcs8.SequenceEqual(pkcs8)) problems.Add("the loaded key is not the saved key");
                }
            }
            await c.DeleteKeyAsync(name);
            if (File.Exists(path)) problems.Add("DeleteKeyAsync left the key file");
            return problems;
        }

        static async Task ExpectLoadRefused(DotNetCrypto c, string name, string problem, List<string> problems)
        {
            try
            {
                using var k = await c.LoadEd25519KeyAsync(name);
                problems.Add(problem);
            }
            catch (CryptographicException) { }
            catch (Exception ex) { problems.Add($"{name}: {ex.GetType().Name} instead of CryptographicException: {ex.Message}"); }
        }
    }

    public class GetSharedSecretArgs
    {
        public string SenderECDHPublicKeyB64 { get; set; } = "";
    }

    public class CrossPlatformSignResult
    {
        public byte[] Signature { get; set; } = Array.Empty<byte>();
        public byte[] PublicKeySpki { get; set; } = Array.Empty<byte>();
    }

    public class CrossPlatformVerifyArgs
    {
        public byte[] Data { get; set; } = Array.Empty<byte>();
        public byte[] Signature { get; set; } = Array.Empty<byte>();
        public byte[] PublicKeySpki { get; set; } = Array.Empty<byte>();
    }

    public class CrossPlatformDigestArgs
    {
        public string HashName { get; set; } = "SHA-256";
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    public class CrossPlatformAesGcmArgs
    {
        public byte[] Secret { get; set; } = Array.Empty<byte>();
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    public class CrossPlatformAesCbcArgs
    {
        public byte[] RawKey { get; set; } = Array.Empty<byte>();
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }
}
