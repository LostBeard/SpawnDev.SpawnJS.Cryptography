namespace SpawnDev.SpawnJS.Cryptography
{
    /// <summary>
    /// PortableKey abstract class
    /// </summary>
    public abstract class PortableKey : IDisposable, IAsyncDisposable
    {
        /// <summary>
        /// Key algorithm
        /// </summary>
        public abstract string AlgorithmName { get; }
        /// <summary>
        /// Returns true if the private key can be extracted
        /// </summary>
        public virtual bool Extractable { get; protected set; } = true;
        /// <summary>
        /// Throws when this key is not extractable. Every platform calls this BEFORE reading key material for an export, so the
        /// browser (SubtleCrypto) and desktop (System.Security.Cryptography) refuse the same way: the same exception type and
        /// the same message. Desktop ignored <c>extractable</c> before this and exported non-extractable private keys.
        /// </summary>
        /// <param name="what">What was asked for, for the message (for example "private key").</param>
        internal void EnsureExtractable(string what)
        {
            if (!Extractable) throw new InvalidOperationException(NotExtractableMessage(AlgorithmName, what));
        }
        /// <summary>The message every platform uses when a non-extractable key is asked to export <paramref name="what"/>.</summary>
        public static string NotExtractableMessage(string algorithmName, string what) =>
            $"The {algorithmName} key is not extractable: its {what} cannot be exported.";
        /// <summary>
        /// Key usages
        /// </summary>
        public virtual string[] Usages { get; protected set; } = Array.Empty<string>();
        /// <summary>
        /// Returns true if this instance has been disposed
        /// </summary>
        public bool IsDisposed { get; protected set; }
        /// <summary>
        /// Dispose instance resources
        /// </summary>
        /// <param name="disposing"></param>
        protected virtual void Dispose(bool disposing) { }
        /// <summary>
        /// Dispose instance resources
        /// </summary>
        public void Dispose()
        {
            if (IsDisposed) return;
            IsDisposed = true;
            GC.SuppressFinalize(this);
            Dispose(true);
        }
        /// <summary>
        /// Dispose instance resources
        /// </summary>
        public virtual ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
        /// <summary>
        /// Instance finalizer
        /// </summary>
        ~PortableKey()
        {
            Dispose(false);
        }
    }
}
