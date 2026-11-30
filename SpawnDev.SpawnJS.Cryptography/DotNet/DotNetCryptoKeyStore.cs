using SpawnDev.SpawnJS.Cryptography.DotNet;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SpawnDev.SpawnJS.Cryptography
{
    public partial class DotNetCrypto
    {
        /// <summary>
        /// The default <see cref="KeyStoreDirectory"/>: "SpawnDev.SpawnJS.Cryptography/Keys" under the user's local application
        /// data folder (Windows: %LOCALAPPDATA%; Linux: $XDG_DATA_HOME or ~/.local/share; macOS: ~/Library/Application Support).
        /// Empty when the platform reports no such folder (then set <see cref="KeyStoreDirectory"/> before saving keys).
        /// </summary>
        public static string DefaultKeyStoreDirectory
        {
            get
            {
                var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
                return string.IsNullOrEmpty(root) ? "" : Path.Combine(root, "SpawnDev.SpawnJS.Cryptography", "Keys");
            }
        }

        /// <summary>
        /// The folder this instance saves keys in (Ed25519 keys go in its "ed25519" subfolder). Defaults to
        /// <see cref="DefaultKeyStoreDirectory"/>, a per-user folder. Set it to keep an app's keys apart from other apps of
        /// the same user, or for tests.
        /// </summary>
        public string KeyStoreDirectory { get; set; } = DefaultKeyStoreDirectory;

        // File layout (all versions start with the 4-byte magic and a version byte):
        //   "SJCK" | version (1) | protection (1 = DPAPI CurrentUser, 0 = none: file permissions only) | body
        // body = the payload, DPAPI-encrypted when protection is 1 (entropy binds it to the key name):
        //   flags (bit 0: has private key, bit 1: extractable) | u16 BE SPKI length | SPKI | [u16 BE PKCS#8 length | PKCS#8]
        static readonly byte[] KeyFileMagic = "SJCK"u8.ToArray();
        const byte KeyFileVersion = 1;
        const byte ProtectionNone = 0;
        const byte ProtectionDpapiCurrentUser = 1;
        const byte FlagHasPrivateKey = 1;
        const byte FlagExtractable = 2;
        const int MaxKeyFileLength = 64 * 1024;

        /// <summary>
        /// Saves an Ed25519 key to a per-user file, <c>&lt;KeyStoreDirectory&gt;/ed25519/&lt;hex of the name&gt;.key</c>
        /// (the name is hex-encoded so names that differ only in case stay distinct on case-insensitive file systems),
        /// replacing any key saved under that name. Written to a temporary file in the same folder, flushed to disk, then
        /// renamed over the target, so a reader sees the old key or the new one, never a partial one.
        /// </summary>
        /// <remarks>
        /// The file holds the key's SPKI and PKCS#8. On Windows they are encrypted with DPAPI
        /// (<see cref="ProtectedData"/>, CurrentUser scope, entropy bound to the key name), so only the same Windows user can
        /// decrypt them, and copying or renaming the file to another key name makes it unreadable. On Linux and macOS the file is
        /// created owner-only (0600) in an owner-only (0700) folder; it is protected by those file permissions alone, so anyone
        /// with root or with access to the user's account (or an unencrypted disk) can read the key.<br/>
        /// A key created with extractable: false IS saved. Persisting into this library's own store is not an export: the
        /// private key bytes never reach the caller, and the loaded key is again non-extractable
        /// (<see cref="ExportPrivateKeyPkcs8(PortableEd25519Key)"/> throws). That is what a browser does with a non-extractable
        /// CryptoKey saved to IndexedDB. Requiring extractable: true here would force a device key to be exportable by any
        /// code that holds it, which is weaker than storing it.
        /// </remarks>
        /// <inheritdoc/>
        public override async Task SaveEd25519KeyAsync(PortableEd25519Key key, string name)
        {
            ArgumentNullException.ThrowIfNull(key);
            ValidateKeyName(name);
            if (key.IsDisposed) throw new ObjectDisposedException(key.GetType().Name);
            if (key is not DotNetEd25519Key keyNet) throw new ArgumentException($"DotNetCrypto cannot save a {key.GetType().Name}.", nameof(key));
            var dir = Ed25519KeyFolder(create: true);
            var path = Ed25519KeyFilePath(name);
            var file = EncodeKeyFile(keyNet, name);
            var temp = Path.Combine(dir, $".{Guid.NewGuid():N}.tmp");
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                await using (var stream = new FileStream(temp, options))
                {
                    await stream.WriteAsync(file);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(temp, path, overwrite: true);
            }
            catch
            {
                try { File.Delete(temp); } catch { }
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(file);
            }
        }

        /// <summary>
        /// Loads the Ed25519 key saved under <paramref name="name"/> from its per-user file (see
        /// <see cref="SaveEd25519KeyAsync(PortableEd25519Key, string)"/>), or null when there is no such file.
        /// </summary>
        /// <inheritdoc/>
        public override async Task<PortableEd25519Key?> LoadEd25519KeyAsync(string name)
        {
            ValidateKeyName(name);
            var path = Ed25519KeyFilePath(name);
            byte[] file;
            try
            {
                // FileShare.Delete: a concurrent SaveEd25519KeyAsync can still rename its new file over this one while it is read
                await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                // a key file is a few hundred bytes; never allocate whatever size a planted file claims
                if (stream.Length > MaxKeyFileLength) throw new CryptographicException($"The Ed25519 key saved as '{name}' cannot be read: the file is {stream.Length} bytes, larger than any key file this library writes.");
                file = new byte[stream.Length];
                await stream.ReadExactlyAsync(file);
            }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
            try
            {
                return DecodeKeyFile(file, name);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(file);
            }
        }

        /// <summary>
        /// Deletes the file of the key saved under <paramref name="name"/>. Returns true when a key was deleted, false when
        /// none was saved under that name.
        /// </summary>
        /// <inheritdoc/>
        public override Task<bool> DeleteKeyAsync(string name)
        {
            ValidateKeyName(name);
            var path = Ed25519KeyFilePath(name);
            if (!File.Exists(path)) return Task.FromResult(false);
            File.Delete(path);
            return Task.FromResult(true);
        }

        /// <summary>The file an Ed25519 key saved under <paramref name="name"/> lives in.</summary>
        internal string Ed25519KeyFilePath(string name) => Path.Combine(Ed25519KeyFolder(create: false), Convert.ToHexString(Encoding.UTF8.GetBytes(name)) + ".key");

        string Ed25519KeyFolder(bool create)
        {
            if (string.IsNullOrEmpty(KeyStoreDirectory))
                throw new InvalidOperationException("DotNetCrypto.KeyStoreDirectory is not set (this platform reports no local application data folder).");
            var dir = Path.Combine(Path.GetFullPath(KeyStoreDirectory), "ed25519");
            if (create)
            {
                if (OperatingSystem.IsWindows())
                {
                    // the folder inherits the ACL of the per-user parent (%LOCALAPPDATA% is the user's own); DPAPI protects the bytes
                    Directory.CreateDirectory(dir);
                }
                else
                {
                    Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    // the library owns this folder: keep it owner-only even if it existed with wider permissions
                    File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }
            return dir;
        }

        static byte[] DpapiEntropy(string name) => Encoding.UTF8.GetBytes("SpawnDev.SpawnJS.Cryptography/ed25519/" + name);

        static byte[] EncodeKeyFile(DotNetEd25519Key key, string name)
        {
            var spki = Ed25519Managed.EncodeSpki(key.PublicKeyBytes);
            var pkcs8 = key.Seed != null ? Ed25519Managed.EncodePkcs8(key.Seed) : null;
            var payload = new byte[1 + 2 + spki.Length + (pkcs8 != null ? 2 + pkcs8.Length : 0)];
            try
            {
                payload[0] = (byte)((pkcs8 != null ? FlagHasPrivateKey : 0) | (key.Extractable ? FlagExtractable : 0));
                var o = 1;
                BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(o), (ushort)spki.Length); o += 2;
                spki.CopyTo(payload, o); o += spki.Length;
                if (pkcs8 != null)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(o), (ushort)pkcs8.Length); o += 2;
                    pkcs8.CopyTo(payload, o);
                }
                byte protection;
                byte[] body;
                if (OperatingSystem.IsWindows())
                {
                    protection = ProtectionDpapiCurrentUser;
                    body = ProtectedData.Protect(payload, DpapiEntropy(name), DataProtectionScope.CurrentUser);
                }
                else
                {
                    protection = ProtectionNone;
                    body = payload;
                }
                var file = new byte[KeyFileMagic.Length + 2 + body.Length];
                KeyFileMagic.CopyTo(file, 0);
                file[KeyFileMagic.Length] = KeyFileVersion;
                file[KeyFileMagic.Length + 1] = protection;
                body.CopyTo(file, KeyFileMagic.Length + 2);
                return file;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                if (pkcs8 != null) CryptographicOperations.ZeroMemory(pkcs8);
            }
        }

        static DotNetEd25519Key DecodeKeyFile(byte[] file, string name)
        {
            CryptographicException Corrupt(string why) => new($"The Ed25519 key saved as '{name}' cannot be read: {why}.");
            if (file.Length < KeyFileMagic.Length + 2 || !file.AsSpan(0, KeyFileMagic.Length).SequenceEqual(KeyFileMagic))
                throw Corrupt("not a key file written by this library");
            if (file[KeyFileMagic.Length] != KeyFileVersion) throw Corrupt($"unknown file version {file[KeyFileMagic.Length]}");
            var protection = file[KeyFileMagic.Length + 1];
            var body = file.AsSpan(KeyFileMagic.Length + 2).ToArray();
            byte[] payload;
            // the protection a file must have on this OS is fixed: a file that claims "none" is refused on Windows, so a
            // planted or downgraded file cannot skip DPAPI
            if (OperatingSystem.IsWindows())
            {
                if (protection != ProtectionDpapiCurrentUser) throw Corrupt("on Windows a key file must be DPAPI-protected");
                try
                {
                    payload = ProtectedData.Unprotect(body, DpapiEntropy(name), DataProtectionScope.CurrentUser);
                }
                catch (CryptographicException ex)
                {
                    throw new CryptographicException($"The Ed25519 key saved as '{name}' cannot be decrypted by this Windows user (DPAPI): it was saved by another user or machine, under another name, or it is corrupt.", ex);
                }
            }
            else
            {
                if (protection != ProtectionNone) throw Corrupt($"protection {protection} is not available on this OS (a file saved on Windows is DPAPI-encrypted for that Windows user)");
                payload = body; // zeroed with the payload below
            }
            byte[]? seed = null;
            try
            {
                var p = payload.AsSpan();
                if (p.Length < 3) throw Corrupt("truncated");
                var flags = p[0];
                if ((flags & ~(FlagHasPrivateKey | FlagExtractable)) != 0) throw Corrupt("unknown flags");
                int o = 1;
                byte[] ReadField(ReadOnlySpan<byte> s, ref int at)
                {
                    if (s.Length < at + 2) throw Corrupt("truncated");
                    int len = BinaryPrimitives.ReadUInt16BigEndian(s.Slice(at)); at += 2;
                    if (s.Length < at + len) throw Corrupt("truncated");
                    var v = s.Slice(at, len).ToArray(); at += len;
                    return v;
                }
                var spki = ReadField(p, ref o);
                var publicKey = Ed25519Managed.DecodeSpki(spki);
                if ((flags & FlagHasPrivateKey) == 0)
                {
                    if (o != p.Length) throw Corrupt("trailing bytes");
                    return new DotNetEd25519Key(publicKey);
                }
                var pkcs8 = ReadField(p, ref o);
                try
                {
                    if (o != p.Length) throw Corrupt("trailing bytes");
                    seed = Ed25519Managed.DecodePkcs8(pkcs8);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pkcs8);
                }
                if (!CryptographicOperations.FixedTimeEquals(Ed25519Managed.GetPublicKey(seed), publicKey))
                    throw Corrupt("the private key does not match the public key");
                var key = new DotNetEd25519Key(seed, publicKey, (flags & FlagExtractable) != 0);
                seed = null; // owned by the key now
                return key;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                if (seed != null) CryptographicOperations.ZeroMemory(seed);
            }
        }
    }
}
