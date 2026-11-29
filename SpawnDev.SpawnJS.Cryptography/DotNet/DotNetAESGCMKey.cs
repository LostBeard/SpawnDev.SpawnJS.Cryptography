using System.Security.Cryptography;

namespace SpawnDev.SpawnJS.Cryptography.DotNet
{
    /// <summary>
    /// Windows, Linux platform AES-GCM key
    /// </summary>
    public class DotNetAESGCMKey : PortableAESGCMKey
    {
        /// <summary>
        /// The platform specific key
        /// </summary>
        /// <remarks>The raw .NET key. Exporting through it bypasses <see cref="SpawnDev.SpawnJS.Cryptography.PortableKey.Extractable"/> (the portable export API refuses a non-extractable key, this object does not). Use the portable API; this property becomes internal at the next major version.</remarks>
        public AesGcm Key { get; protected set; }
        /// <summary>
        /// The key tag size
        /// </summary>
        public override int TagSizeBytes => Key?.TagSizeInBytes ?? 0;
        /// <summary>
        /// Creates a new instance
        /// </summary>
        /// <param name="key"></param>
        /// <param name="nonceSizeBytes"></param>
        public DotNetAESGCMKey(AesGcm key, int nonceSizeBytes)
        {
            Key = key;
            NonceSizeBytes = nonceSizeBytes;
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
