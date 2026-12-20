using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace EstSign.Core.Xades;

/// <summary>
/// Canonicalizes a detached XML subtree (<c>ds:SignedInfo</c>, <c>xades:SignedProperties</c>)
/// so it can be digested.
/// </summary>
// Exclusive C14N over a detached subtree. Checked against all three real fixtures.
//
// No ancestor-xmlns copy-down step. It made no difference on any fixture, ImportNode keeps the
// resolved namespaces. CanonicalizationRegressionTests pins that.
//
// Don't use SignedXml. It can't give you a digest without a private key and signing in the same
// call, and it can't resolve references to zip entries.
internal static class Canonicalizer
{
    /// <summary>
    /// Canonicalizes <paramref name="node"/> using the given algorithm URI and returns the
    /// canonical bytes.
    /// </summary>
    /// <param name="node">The element to canonicalize, still attached to its original document.</param>
    /// <param name="algorithm">
    /// A canonicalization algorithm URI. Only <see cref="XadesConstants.Algorithms.ExcC14N"/> is
    /// implemented — no fixture has ever been observed to declare anything else, and no
    /// in-box .NET <see cref="Transform"/> implements C14N 1.1. Anything else throws rather than
    /// silently falling back to exclusive C14N, which would produce a signature over the wrong
    /// bytes — the single worst failure mode available in this domain.
    /// </param>
    public static byte[] Canonicalize(XmlNode node, string algorithm)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(algorithm);

        if (!string.Equals(algorithm, XadesConstants.Algorithms.ExcC14N, StringComparison.Ordinal))
        {
            throw new NotSupportedException(
                $"Canonicalization algorithm '{algorithm}' is not supported; only exclusive C14N " +
                $"('{XadesConstants.Algorithms.ExcC14N}') is implemented. See Canonicalizer's " +
                "remarks for why C14N 1.1 is deliberately not hand-written.");
        }

        // Clone into a standalone document, that's what the signatures were canonicalized over.
        // Doing it in place could pick up context from the larger tree.
        var detachedDocument = new XmlDocument { PreserveWhitespace = true };
        var imported = detachedDocument.ImportNode(node, deep: true);
        detachedDocument.AppendChild(imported);

        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(detachedDocument);
        using var outputStream = (Stream)transform.GetOutput(typeof(Stream));
        using var buffer = new MemoryStream();
        outputStream.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>
    /// Convenience: canonicalize then hash, which is what every caller actually wants.
    /// </summary>
    /// <param name="node">The element to canonicalize, still attached to its original document.</param>
    /// <param name="c14nAlgorithm">A canonicalization algorithm URI; only exclusive C14N is implemented.</param>
    /// <param name="digestAlgorithm">
    /// A digest algorithm URI from <see cref="XadesConstants.Algorithms"/> — note SHA-384 sits in
    /// a different namespace from its neighbours.
    /// </param>
    public static byte[] CanonicalizeAndDigest(XmlNode node, string c14nAlgorithm, string digestAlgorithm)
    {
        var canonical = Canonicalize(node, c14nAlgorithm);
        return Digest(canonical, digestAlgorithm);
    }

    /// <summary>
    /// Hashes <paramref name="data"/> with the algorithm a <c>ds:DigestMethod/@Algorithm</c> names.
    /// <c>ContainerValidator</c> calls it directly for a data file's own bytes, which are digested
    /// as they are (no canonicalization — they are not XML).
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The algorithm is not implemented — SHA-1 above all, which is deliberate: see
    /// <c>ValidationSubIndications.CryptoConstraintsFailureNoPoe</c> for what a validator does with
    /// that.
    /// </exception>
    public static byte[] Digest(byte[] data, string digestAlgorithm) =>
        digestAlgorithm switch
        {
            XadesConstants.Algorithms.Sha256 => SHA256.HashData(data),
            XadesConstants.Algorithms.Sha384 => SHA384.HashData(data),
            XadesConstants.Algorithms.Sha512 => SHA512.HashData(data),
            _ => throw new NotSupportedException($"Digest algorithm '{digestAlgorithm}' is not supported."),
        };
}
