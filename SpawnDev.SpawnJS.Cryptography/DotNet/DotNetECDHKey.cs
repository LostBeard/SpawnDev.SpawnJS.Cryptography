
using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography.DotNet
{
    /// <summary>
    /// Windows, Linux platform ECDH key
    /// </summary>
    public class DotNetECDHKey : PortableECDHKey
    {
        /// <summary>
        /// The platform specific key
        /// </summary>
        /// <remarks>The raw .NET key. Exporting through it bypasses <see cref="SpawnDev.SpawnJS.Cryptography.PortableKey.Extractable"/> (the portable export API refuses a non-extractable key, this object does not). Use the portable API; this property becomes internal at the next major version.</remarks>
        public ECDiffieHellman Key { get; protected set; }
        /// <summary>
        /// The named curve
        /// </summary>
        public override string NamedCurve => $"P-{Key.KeySize}";
        /// <summary>
        /// Create a new instance
        /// </summary>
        /// <param name="key"></param>
        /// <summary>A key with the given extractability (see <see cref="PortableKey.Extractable"/>).</summary>
        public DotNetECDHKey(ECDiffieHellman key, bool extractable) : this(key) { Extractable = extractable; }
        public DotNetECDHKey(ECDiffieHellman key)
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
