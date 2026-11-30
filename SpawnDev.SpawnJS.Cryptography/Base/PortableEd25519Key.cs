namespace SpawnDev.SpawnJS.Cryptography
{
    /// <summary>
    /// Ed25519 abstract key class.
    /// Ed25519 is EdDSA (Edwards-curve Digital Signature Algorithm), NOT ECDSA.
    /// Fixed curve (Curve25519), fixed hash (SHA-512), 32-byte public keys, 64-byte signatures.
    /// </summary>
    public abstract class PortableEd25519Key : PortableKey
    {
        /// <summary>
        /// Key algorithm
        /// </summary>
        public override string AlgorithmName { get; } = "Ed25519";
        /// <summary>
        /// Key usages
        /// </summary>
        public override string[] Usages { get; protected set; } = new string[] { "sign", "verify" };
        /// <summary>
        /// True when this key holds a private key (it can sign); false for a public-only key, such as a peer's key imported
        /// from its SPKI, which can only verify. Signing or exporting the private key of a public-only key throws
        /// InvalidOperationException ("Key does not contain a private key") on every platform.<br/>
        /// This is independent of <see cref="PortableKey.Extractable"/>: a non-extractable key has a private key (it signs)
        /// that cannot be exported.
        /// </summary>
        public abstract bool HasPrivateKey { get; }
    }
}
