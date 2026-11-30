using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using SpawnDev.SpawnJS.Cryptography;

namespace BrowserWasmDemo.Shared
{
    /// <summary>One malformed Ed25519 import: whether it was refused, and how.</summary>
    public class MalformedImportAttempt
    {
        public string Case { get; set; } = "";
        public bool Imported { get; set; }
        public string? ExceptionType { get; set; }
        public string? Message { get; set; }
        /// <summary>The refusal's message must start with this ("Invalid Ed25519 SPKI" or "Invalid Ed25519 PKCS8").</summary>
        public string ExpectedMessagePrefix { get; set; } = "";
    }

    /// <summary>
    /// Imports malformed Ed25519 SPKI and PKCS8 (truncated, wrong algorithm OID, garbage, empty), alone and as a pair with a
    /// valid other half. This one file is compiled into the browser demo (BrowserWASMCrypto) and the test server
    /// (DotNetCrypto), so both platforms run identical cases. Every case must throw
    /// System.Security.Cryptography.CryptographicException whose message names the bad part. Before the fix the browser
    /// swallowed the WebCrypto error, permanently switched the whole runtime to the managed Ed25519 fallback, and only then
    /// threw (from the managed decoder).
    /// </summary>
    public static class Ed25519MalformedImportProbe
    {
        public const int CaseCount = 8;
        public static async Task<List<MalformedImportAttempt>> RunAsync(IPortableCrypto c)
        {
            byte[] spki, pkcs8;
            using (var src = await c.GenerateEd25519Key(true))
            {
                spki = await c.ExportPublicKeySpki(src);
                pkcs8 = await c.ExportPrivateKeyPkcs8(src);
            }
            // OID 1.3.101.112 (Ed25519) ends in 0x70; 0x6E is 1.3.101.110 (X25519): a well-formed key of the wrong algorithm.
            byte[] WrongOid(byte[] der) { var d = (byte[])der.Clone(); var i = Array.IndexOf(d, (byte)0x70); d[i] = 0x6E; return d; }
            var badSpki = new (string Name, byte[] Data)[]
            {
                ("SPKI empty", Array.Empty<byte>()),
                ("SPKI truncated", spki.Take(spki.Length - 1).ToArray()),
                ("SPKI wrong algorithm OID (X25519)", WrongOid(spki)),
                ("SPKI garbage", Enumerable.Repeat((byte)0xA5, spki.Length).ToArray()),
            };
            var badPkcs8 = new (string Name, byte[] Data)[]
            {
                ("PKCS8 truncated", pkcs8.Take(pkcs8.Length - 1).ToArray()),
                ("PKCS8 wrong algorithm OID (X25519)", WrongOid(pkcs8)),
                ("PKCS8 garbage", Enumerable.Repeat((byte)0x5A, pkcs8.Length).ToArray()),
            };
            var results = new List<MalformedImportAttempt>();
            async Task Try(string name, string expectedPrefix, Func<Task<PortableEd25519Key>> import)
            {
                var a = new MalformedImportAttempt { Case = name, ExpectedMessagePrefix = expectedPrefix };
                try { using var k = await import(); a.Imported = true; }
                catch (Exception ex) { a.ExceptionType = ex.GetType().FullName; a.Message = ex.Message; }
                results.Add(a);
            }
            foreach (var (name, data) in badSpki)
                await Try($"{name} (public key import)", "Invalid Ed25519 SPKI", () => c.ImportEd25519Key(data));
            // a pair: the bad half must be named whichever half the platform parses first
            await Try("SPKI truncated + valid PKCS8 (pair import)", "Invalid Ed25519 SPKI", () => c.ImportEd25519Key(badSpki[1].Data, pkcs8, false));
            foreach (var (name, data) in badPkcs8)
                await Try($"valid SPKI + {name} (pair import)", "Invalid Ed25519 PKCS8", () => c.ImportEd25519Key(spki, data, false));
            return results;
        }

        /// <summary>Every way <paramref name="results"/> breaks the contract, labelled with <paramref name="side"/>.</summary>
        public static List<string> Problems(string side, List<MalformedImportAttempt> results)
        {
            var problems = new List<string>();
            if (results.Count != CaseCount) problems.Add($"[{side}] {results.Count} cases, expected {CaseCount}");
            foreach (var a in results)
            {
                if (a.Imported) problems.Add($"{a.Case} [{side}]: a malformed key was IMPORTED");
                else if (a.ExceptionType != typeof(System.Security.Cryptography.CryptographicException).FullName || a.Message == null || !a.Message.StartsWith(a.ExpectedMessagePrefix, StringComparison.Ordinal))
                    problems.Add($"{a.Case} [{side}]: threw {a.ExceptionType}: '{a.Message}', expected CryptographicException: '{a.ExpectedMessagePrefix}...'");
            }
            return problems;
        }
    }
}
