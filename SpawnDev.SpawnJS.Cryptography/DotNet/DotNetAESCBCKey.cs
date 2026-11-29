using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography.DotNet
{
    /// <summary>
    /// Windows, Linux platform AES-CBC key
    /// </summary>
    public class DotNetAESCBCKey : PortableAESCBCKey
    {
        /// <summary>
        /// The platform specific key
        /// </summary>
        /// <remarks>The raw .NET key. Exporting through it bypasses <see cref="SpawnDev.SpawnJS.Cryptography.PortableKey.Extractable"/> (the portable export API refuses a non-extractable key, this object does not). Use the portable API; this property becomes internal at the next major version.</remarks>
        public Aes Key { get; protected set; }
        /// <summary>
        /// The key size
        /// </summary>
        public override int KeySize => Key?.KeySize ?? 0;
        /// <summary>
        /// Creates a new instance
        /// </summary>
        /// <param name="key"></param>
        /// <summary>A key with the given extractability (see <see cref="PortableKey.Extractable"/>).</summary>
        public DotNetAESCBCKey(Aes key, bool extractable) : this(key) { Extractable = extractable; }
        public DotNetAESCBCKey(Aes key)
        {
            Key = key;
        }
        /// <summary>
        /// Dispose instance resources
        /// </summary>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Key?.Dispose();
            }
        }
    }
}
