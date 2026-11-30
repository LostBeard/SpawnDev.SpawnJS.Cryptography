using SpawnDev.SpawnJS.Cryptography.BrowserWASM;
using SpawnDev.SpawnJS.Cryptography.DotNet;
using SpawnDev.SpawnJS.JSObjects;
using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography
{
    public partial class BrowserWASMCrypto
    {
        /// <summary>The IndexedDB database this library keeps saved keys in (one per origin).</summary>
        public const string KeyStoreDatabaseName = "SpawnDev.SpawnJS.Cryptography.Keys";
        /// <summary>The object store (in <see cref="KeyStoreDatabaseName"/>) that holds saved Ed25519 keys, keyed by name.</summary>
        public const string Ed25519KeyStoreName = "ed25519";

        /// <summary>
        /// Saves an Ed25519 key in IndexedDB (database <see cref="KeyStoreDatabaseName"/>, store
        /// <see cref="Ed25519KeyStoreName"/>) under <paramref name="name"/>, replacing any key saved under that name, in one
        /// readwrite transaction with strict durability (the task completes when the transaction has committed).
        /// </summary>
        /// <remarks>
        /// A WebCrypto key (<see cref="BrowserWASMEd25519Key"/>) is stored as its CryptoKey objects by structured clone. It is
        /// never exported: a non-extractable key stays non-extractable when loaded, and no script, this library included, can
        /// read its private key bytes from the store. Any script on this origin can still LOAD the stored CryptoKey and sign
        /// with it (the key belongs to the origin, as with any CryptoKey the origin holds); it cannot export it.<br/>
        /// A managed-fallback key (<see cref="DotNetEd25519Key"/>, what a browser without WebCrypto Ed25519 gets) has no
        /// CryptoKey to clone, so its SPKI and PKCS#8 bytes are stored. That is allowed only for a key created extractable
        /// (its owner can export those bytes anyway); a non-extractable managed key is refused with
        /// InvalidOperationException, because storing it would leave its private key bytes readable by any script on this
        /// origin. A public-only managed key stores its SPKI only.
        /// </remarks>
        /// <inheritdoc/>
        public override async Task SaveEd25519KeyAsync(PortableEd25519Key key, string name)
        {
            ArgumentNullException.ThrowIfNull(key);
            ValidateKeyName(name);
            if (key.IsDisposed) throw new ObjectDisposedException(key.GetType().Name);
            using var record = new StoredEd25519Key { FormatVersion = 1 };
            if (key is BrowserWASMEd25519Key keyJS)
            {
                // structured clone of the CryptoKey objects; never an export
                using var publicKey = keyJS.Key.PublicKey;
                if (publicKey == null) throw new ArgumentException("The key has no public key.", nameof(key));
                using var privateKey = keyJS.Key.PrivateKey;
                record.Kind = StoredEd25519Key.KindWebCrypto;
                record.PublicKey = publicKey;
                if (privateKey != null) record.PrivateKey = privateKey;
            }
            else if (key is DotNetEd25519Key keyNet)
            {
                if (keyNet.Seed != null && !keyNet.Extractable)
                    throw new InvalidOperationException(ManagedNonExtractableSaveMessage);
                record.Kind = StoredEd25519Key.KindManaged;
                using (var spki = new Uint8Array(Ed25519Managed.EncodeSpki(keyNet.PublicKeyBytes))) record.Spki = spki;
                if (keyNet.Seed != null)
                {
                    var pkcs8 = Ed25519Managed.EncodePkcs8(keyNet.Seed);
                    try
                    {
                        using var pkcs8Array = new Uint8Array(pkcs8);
                        record.Pkcs8 = pkcs8Array;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(pkcs8);
                    }
                }
            }
            else throw new ArgumentException($"BrowserWASMCrypto cannot save a {key.GetType().Name}.", nameof(key));

            using var db = await OpenKeyStoreAsync();
            try
            {
                // Every request is issued synchronously after the transaction is created: an IndexedDB transaction commits as
                // soon as control returns to the event loop with nothing pending, so nothing may be awaited in between.
                using var tx = db.Transaction(Ed25519KeyStoreName, "readwrite", new IDBDatabaseTransactionOptions { Durability = "strict" });
                var committed = WaitForTransactionAsync(tx);
                using (var store = tx.ObjectStore<string, StoredEd25519Key>(Ed25519KeyStoreName))
                using (var put = store.Put(record, name)) { }
                await committed;
            }
            finally
            {
                db.Close();
            }
        }

        /// <summary>The message <see cref="SaveEd25519KeyAsync(PortableEd25519Key, string)"/> refuses a non-extractable managed key with.</summary>
        public static string ManagedNonExtractableSaveMessage =>
            "This Ed25519 key is a managed key (this browser has no WebCrypto Ed25519) created with extractable: false. The browser can " +
            "store a managed key only as its private key bytes in IndexedDB, where any script on this origin could read them, so it " +
            "is not saved. Keep it in memory only, or create it with extractable: true to persist it (its stored bytes are then " +
            "readable by same-origin script).";

        /// <summary>
        /// Loads the Ed25519 key saved under <paramref name="name"/>, or null when none is saved. A WebCrypto key comes back as
        /// a <see cref="BrowserWASMEd25519Key"/> holding the stored CryptoKeys, with the extractability it was saved with. A
        /// managed-fallback key's bytes are imported through this instance like
        /// <see cref="ImportEd25519Key(byte[], byte[], bool)"/> (extractable), so it becomes a WebCrypto key when this browser
        /// supports WebCrypto Ed25519.
        /// </summary>
        /// <inheritdoc/>
        public override async Task<PortableEd25519Key?> LoadEd25519KeyAsync(string name)
        {
            ValidateKeyName(name);
            StoredEd25519Key? record;
            using (var db = await OpenKeyStoreAsync())
            {
                try
                {
                    using var tx = db.Transaction(Ed25519KeyStoreName, "readonly");
                    using var store = tx.ObjectStore<string, StoredEd25519Key?>(Ed25519KeyStoreName);
                    record = await store.GetAsync(name);
                }
                finally
                {
                    db.Close();
                }
            }
            if (record == null) return null;
            using (record)
            {
                var kind = record.Kind;
                if (record.FormatVersion != 1) throw new CryptographicException($"The Ed25519 key saved as '{name}' has an unknown format version.");
                if (kind == StoredEd25519Key.KindWebCrypto)
                {
                    var publicKey = record.PublicKey;
                    var privateKey = record.PrivateKey;
                    try
                    {
                        if (publicKey == null || !IsEd25519CryptoKey(publicKey, "public") || (privateKey != null && !IsEd25519CryptoKey(privateKey, "private")))
                            throw new CryptographicException($"The Ed25519 key saved as '{name}' is not a valid Ed25519 key pair.");
                        var pair = new CryptoKeyPair { PublicKey = publicKey };
                        if (privateKey != null) pair.PrivateKey = privateKey;
                        return new BrowserWASMEd25519Key(pair);
                    }
                    finally
                    {
                        // the pair holds its own references to the CryptoKeys
                        publicKey?.Dispose();
                        privateKey?.Dispose();
                    }
                }
                if (kind == StoredEd25519Key.KindManaged)
                {
                    using var spkiArray = record.Spki;
                    using var pkcs8Array = record.Pkcs8;
                    if (spkiArray == null) throw new CryptographicException($"The Ed25519 key saved as '{name}' has no public key.");
                    var spki = spkiArray.ReadBytes();
                    if (pkcs8Array == null) return await ImportEd25519Key(spki, true);
                    var pkcs8 = pkcs8Array.ReadBytes();
                    try
                    {
                        return await ImportEd25519Key(spki, pkcs8, true);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(pkcs8);
                    }
                }
                throw new CryptographicException($"The entry saved as '{name}' is not an Ed25519 key written by this library.");
            }
        }

        /// <summary>
        /// Deletes the key saved under <paramref name="name"/> in one readwrite transaction. Returns true when a key was
        /// deleted, false when none was saved under that name.
        /// </summary>
        /// <inheritdoc/>
        public override async Task<bool> DeleteKeyAsync(string name)
        {
            ValidateKeyName(name);
            using var db = await OpenKeyStoreAsync();
            try
            {
                using var tx = db.Transaction(Ed25519KeyStoreName, "readwrite", new IDBDatabaseTransactionOptions { Durability = "strict" });
                var committed = WaitForTransactionAsync(tx);
                Task<string?> existing;
                using (var store = tx.ObjectStore<string, StoredEd25519Key>(Ed25519KeyStoreName))
                {
                    // both requests issued before any await (see SaveEd25519KeyAsync); they run in order inside the transaction
                    existing = store.GetKey<string?>(name).WaitAsync();
                    using var delete = store.Delete(name);
                }
                var found = await existing;
                await committed;
                return found != null;
            }
            finally
            {
                db.Close();
            }
        }

        static bool IsEd25519CryptoKey(CryptoKey key, string type) => key.Type == type && key.AlgorithmName == Algorithm.Ed25519;

        /// <summary>
        /// Opens the key store database at its CURRENT version (a later library version that adds a store bumps the version;
        /// opening at a fixed version would then fail with VersionError). A new database is created at version 1 with the
        /// store. A database that exists without the store (created by something else under this library's name) is
        /// upgraded by one version to add it, so the store can never be missing.
        /// </summary>
        async Task<IDBDatabase> OpenKeyStoreAsync()
        {
            if (!JS.Has("indexedDB")) throw new NotSupportedException("IndexedDB is not available in this context, so keys cannot be saved.");
            using var factory = JS.Get<IDBFactory>("indexedDB");
            var db = await factory.OpenAsync(KeyStoreDatabaseName, OnKeyStoreUpgradeNeeded);
            if (db.ObjectStoreNames.Contains(Ed25519KeyStoreName)) return db;
            var version = db.Version;
            db.Close();
            db.Dispose();
            return await factory.OpenAsync(KeyStoreDatabaseName, version + 1, OnKeyStoreUpgradeNeeded);
        }

        static void OnKeyStoreUpgradeNeeded(IDBVersionChangeEvent evt)
        {
            using var request = evt.Target;
            using var db = request.Result;
            if (!db.ObjectStoreNames.Contains(Ed25519KeyStoreName))
            {
                using var store = db.CreateObjectStore<string, StoredEd25519Key>(Ed25519KeyStoreName);
            }
        }

        /// <summary>
        /// Completes when the transaction commits; faults when it aborts (a failed request aborts its transaction). Must be
        /// called before the transaction's requests are issued, so no event can be missed.
        /// </summary>
        static Task WaitForTransactionAsync(IDBTransaction tx)
        {
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Action? onComplete = null;
            Action? onAbort = null;
            void Detach()
            {
                tx.OnComplete -= onComplete!;
                tx.OnAbort -= onAbort!;
            }
            onComplete = () =>
            {
                Detach();
                tcs.TrySetResult();
            };
            onAbort = () =>
            {
                using var error = tx.Error;
                var ex = error?.ToException() ?? new Exception("The IndexedDB transaction was aborted.");
                Detach();
                tcs.TrySetException(ex);
            };
            tx.OnComplete += onComplete;
            tx.OnAbort += onAbort;
            return tcs.Task;
        }
    }
}

namespace SpawnDev.SpawnJS.Cryptography.BrowserWASM
{
    /// <summary>
    /// One saved Ed25519 key as it sits in IndexedDB: a plain object. A WebCrypto key is <c>{ v: 1, kind: "webcrypto",
    /// publicKey: CryptoKey, privateKey?: CryptoKey }</c> (structured-cloned CryptoKeys); a managed-fallback key is
    /// <c>{ v: 1, kind: "managed", spki: Uint8Array, pkcs8?: Uint8Array }</c>.
    /// </summary>
    internal sealed class StoredEd25519Key : CryptoKeyPair
    {
        public const string KindWebCrypto = "webcrypto";
        public const string KindManaged = "managed";
        public StoredEd25519Key(SpawnJSObjectReference _ref) : base(_ref) { }
        public StoredEd25519Key() : base() { }
        public int? FormatVersion { get => JSRef!.Get<int?>("v"); set => JSRef!.Set("v", value); }
        public string? Kind { get => JSRef!.Get<string?>("kind"); set => JSRef!.Set("kind", value); }
        public Uint8Array? Spki { get => JSRef!.Get<Uint8Array?>("spki"); set => JSRef!.Set("spki", value); }
        public Uint8Array? Pkcs8 { get => JSRef!.Get<Uint8Array?>("pkcs8"); set => JSRef!.Set("pkcs8", value); }
    }
}
