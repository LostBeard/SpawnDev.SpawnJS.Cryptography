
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
        /// <summary>A key with the given extractability (see <see cref="PortableKey.Extractable"/>).</summary>
        /// <param name="key"></param>
        /// <param name="extractable">false = the secret or private key can never be exported.</param>
        public DotNetECDHKey(ECDiffieHellman key, bool extractable) : this(key) { Extractable = extractable; }
        /// <summary>
        /// Create a new instance (extractable)
        /// </summary>
        /// <param name="key"></param>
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
