using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using SpawnDev.SpawnJS.Cryptography;

namespace BrowserWasmDemo.Shared
{
    /// <summary>One key store check: what was checked, and the problem when it failed (null when it passed).</summary>
    public class KeyStoreStep
    {
        public string Case { get; set; } = "";
        public string? Problem { get; set; }
    }

    /// <summary>
    /// The Ed25519 key store contract (SaveEd25519KeyAsync / LoadEd25519KeyAsync / DeleteKeyAsync and HasPrivateKey), run
    /// identically on BrowserWASMCrypto (IndexedDB) and on DotNetCrypto (per-user files) on the test server: this one file is
    /// compiled into both. Every load goes through a FRESH crypto instance (<c>fresh()</c>), so nothing can come from an
    /// instance's memory. Names start with <c>prefix</c> and every key the probe saves is deleted before it returns.
    /// </summary>
    public static class KeyStoreProbe
    {
        public static readonly string[] ExpectedCases =
        {
            "absent name loads null",
            "non-extractable key: save, load in a fresh instance",
            "extractable key: save, load, same PKCS#8",
            "public-only key: HasPrivateKey false, save allowed, loads public-only",
            "save replaces the key under the same name",
            "names differing only in case are distinct keys",
            "delete: true, then load null, then false",
            "invalid names throw ArgumentException",
            "longest valid name round-trips",
        };

        public static async Task<List<KeyStoreStep>> RunAsync(IPortableCrypto c, Func<IPortableCrypto> fresh, string prefix)
        {
            var steps = new List<KeyStoreStep>();
            var saved = new List<string>();
            var message = Encoding.UTF8.GetBytes("key store probe");
            async Task Step(string name, Func<Task> body)
            {
                var s = new KeyStoreStep { Case = name };
                try { await body(); }
                catch (Exception ex) { s.Problem = $"{ex.GetType().FullName}: {ex.Message}"; }
                steps.Add(s);
            }
            async Task Save(PortableEd25519Key key, string name)
            {
                saved.Add(name);
                await c.SaveEd25519KeyAsync(key, name);
            }
            async Task<PortableEd25519Key> LoadFresh(string name) =>
                await fresh().LoadEd25519KeyAsync(name) ?? throw new Exception($"'{name}' loaded null after it was saved");
            // the loaded key and the original are the same key: each verifies the other's signature
            async Task SameKey(PortableEd25519Key original, PortableEd25519Key loaded, string what)
            {
                if (!await c.Verify(original, message, await c.Sign(loaded, message))) throw new Exception($"{what}: the original key did not verify the loaded key's signature");
                if (!await c.Verify(loaded, message, await c.Sign(original, message))) throw new Exception($"{what}: the loaded key did not verify the original key's signature");
            }
            async Task ExpectExportRefused(PortableEd25519Key key, string what)
            {
                try
                {
                    await c.ExportPrivateKeyPkcs8(key);
                }
                catch (InvalidOperationException ex) when (ex.Message == PortableKey.NotExtractableMessage("Ed25519", "private key"))
                {
                    return;
                }
                throw new Exception($"{what}: a non-extractable key EXPORTED its private key");
            }

            try
            {
                await Step(ExpectedCases[0], async () =>
                {
                    using var k = await fresh().LoadEd25519KeyAsync(prefix + "absent");
                    if (k != null) throw new Exception("a name nothing was saved under loaded a key");
                });

                await Step(ExpectedCases[1], async () =>
                {
                    using var key = await c.GenerateEd25519Key(false);
                    if (!key.HasPrivateKey) throw new Exception("a generated key reports HasPrivateKey false");
                    await Save(key, prefix + "nonextractable");
                    using var loaded = await LoadFresh(prefix + "nonextractable");
                    if (loaded.GetType() != key.GetType()) throw new Exception($"saved a {key.GetType().Name}, loaded a {loaded.GetType().Name}");
                    if (!loaded.HasPrivateKey) throw new Exception("the loaded key reports HasPrivateKey false");
                    if (loaded.Extractable) throw new Exception("the loaded key is EXTRACTABLE (saved non-extractable)");
                    await ExpectExportRefused(loaded, "loaded");
                    await SameKey(key, loaded, "non-extractable");
                    var loadedSpki = await c.ExportPublicKeySpki(loaded);
                    var savedSpki = await c.ExportPublicKeySpki(key);
                    if (!loadedSpki.SequenceEqual(savedSpki)) throw new Exception("the loaded public key differs");
                });

                await Step(ExpectedCases[2], async () =>
                {
                    using var key = await c.GenerateEd25519Key(true);
                    await Save(key, prefix + "extractable");
                    using var loaded = await LoadFresh(prefix + "extractable");
                    if (!loaded.Extractable) throw new Exception("the loaded key is not extractable (saved extractable)");
                    if (!loaded.HasPrivateKey) throw new Exception("the loaded key reports HasPrivateKey false");
                    var loadedPkcs8 = await c.ExportPrivateKeyPkcs8(loaded);
                    var savedPkcs8 = await c.ExportPrivateKeyPkcs8(key);
                    if (!loadedPkcs8.SequenceEqual(savedPkcs8)) throw new Exception("the loaded PKCS#8 differs from the saved key's");
                    await SameKey(key, loaded, "extractable");
                });

                await Step(ExpectedCases[3], async () =>
                {
                    using var pair = await c.GenerateEd25519Key(true);
                    using var pub = await c.ImportEd25519Key(await c.ExportPublicKeySpki(pair));
                    if (pub.HasPrivateKey) throw new Exception("a key imported from an SPKI reports HasPrivateKey true");
                    await Save(pub, prefix + "publiconly");
                    using var loaded = await LoadFresh(prefix + "publiconly");
                    if (loaded.HasPrivateKey) throw new Exception("the loaded public-only key reports HasPrivateKey true");
                    if (!await c.Verify(loaded, message, await c.Sign(pair, message))) throw new Exception("the loaded public key did not verify the pair's signature");
                    try
                    {
                        await c.Sign(loaded, message);
                        throw new Exception("a public-only loaded key SIGNED");
                    }
                    catch (InvalidOperationException ex) when (ex.Message == "Key does not contain a private key") { }
                });

                await Step(ExpectedCases[4], async () =>
                {
                    using var first = await c.GenerateEd25519Key(false);
                    using var second = await c.GenerateEd25519Key(false);
                    await Save(first, prefix + "replace");
                    await Save(second, prefix + "replace");
                    using var loaded = await LoadFresh(prefix + "replace");
                    var sig = await c.Sign(loaded, message);
                    if (await c.Verify(first, message, sig)) throw new Exception("the name still holds the FIRST key after the second was saved");
                    if (!await c.Verify(second, message, sig)) throw new Exception("the name does not hold the second key");
                });

                await Step(ExpectedCases[5], async () =>
                {
                    using var upper = await c.GenerateEd25519Key(false);
                    using var lower = await c.GenerateEd25519Key(false);
                    await Save(upper, prefix + "CaseKey");
                    await Save(lower, prefix + "casekey");
                    using var loadedUpper = await LoadFresh(prefix + "CaseKey");
                    using var loadedLower = await LoadFresh(prefix + "casekey");
                    if (!await c.Verify(upper, message, await c.Sign(loadedUpper, message))) throw new Exception("'CaseKey' does not hold its key (overwritten by 'casekey'?)");
                    if (!await c.Verify(lower, message, await c.Sign(loadedLower, message))) throw new Exception("'casekey' does not hold its key");
                });

                await Step(ExpectedCases[6], async () =>
                {
                    using var key = await c.GenerateEd25519Key(false);
                    await Save(key, prefix + "delete");
                    if (!await fresh().DeleteKeyAsync(prefix + "delete")) throw new Exception("deleting a saved key returned false");
                    using var after = await fresh().LoadEd25519KeyAsync(prefix + "delete");
                    if (after != null) throw new Exception("a deleted key still loads");
                    if (await fresh().DeleteKeyAsync(prefix + "delete")) throw new Exception("deleting an absent key returned true");
                });

                await Step(ExpectedCases[7], async () =>
                {
                    using var key = await c.GenerateEd25519Key(true);
                    var bad = new[] { "", ".hidden", "..", "a/b", "a\\b", "a b", "a:b", "\u00e9t\u00e9", "nul\0", new string('a', PortableCrypto.MaxKeyNameLength + 1) };
                    var problems = new List<string>();
                    foreach (var name in bad)
                    {
                        foreach (var (op, call) in new (string, Func<Task>)[]
                        {
                            ("save", () => c.SaveEd25519KeyAsync(key, name)),
                            ("load", () => c.LoadEd25519KeyAsync(name)),
                            ("delete", () => c.DeleteKeyAsync(name)),
                        })
                        {
                            try
                            {
                                await call();
                                problems.Add($"{op} accepted the name '{name}'");
                            }
                            catch (ArgumentException) { }
                            catch (Exception ex) { problems.Add($"{op} '{name}': {ex.GetType().Name} instead of ArgumentException"); }
                        }
                    }
                    if (problems.Count > 0) throw new Exception(string.Join("; ", problems));
                });

                await Step(ExpectedCases[8], async () =>
                {
                    var name = (prefix + "A-b_c.9").PadRight(PortableCrypto.MaxKeyNameLength, 'z');
                    using var key = await c.GenerateEd25519Key(false);
                    await Save(key, name);
                    using var loaded = await LoadFresh(name);
                    await SameKey(key, loaded, "longest name");
                });
            }
            finally
            {
                foreach (var name in saved.Distinct())
                {
                    try { await c.DeleteKeyAsync(name); } catch { }
                }
            }
            return steps;
        }

        /// <summary>Every problem in <paramref name="steps"/>, labelled with <paramref name="side"/>; also flags missing or extra cases.</summary>
        public static List<string> Problems(string side, List<KeyStoreStep> steps)
        {
            var problems = new List<string>();
            var cases = steps.Select(s => s.Case).ToList();
            if (!cases.SequenceEqual(ExpectedCases)) problems.Add($"[{side}] ran cases [{string.Join(", ", cases)}], expected [{string.Join(", ", ExpectedCases)}]");
            foreach (var s in steps)
                if (s.Problem != null) problems.Add($"[{side}] {s.Case}: {s.Problem}");
            return problems;
        }
    }
}
