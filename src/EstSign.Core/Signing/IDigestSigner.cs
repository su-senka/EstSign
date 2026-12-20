using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EstSign.Core.Xades;

namespace EstSign.Core.Signing;

/// <summary>
/// Signs a digest. The one abstraction that keeps <c>EstSign.Core</c> knowing nothing about
/// Smart-ID or Mobile-ID.
/// </summary>
// Core only knows this interface. SmartId and MobileId implement it, X509DigestSigner does for
// local keys. Core must never reference a concrete signer.
//
// Async with cancellation because the real ones long-poll while someone taps a phone.
public interface IDigestSigner
{
    /// <summary>The certificate whose private key will produce the signature.</summary>
    // Needed before signing, it goes into KeyInfo and SigningCertificate, which the signature
    // covers. For Smart-ID/Mobile-ID it comes from a separate certificate request first.
    X509Certificate2 Certificate { get; }

    /// <summary>Signs <paramref name="digest"/> and returns the raw signature value.</summary>
    /// <param name="digest">The bytes to sign — already hashed; no implementation hashes again.</param>
    /// <param name="digestAlgorithm">
    /// A digest algorithm URI from <c>XadesConstants.Algorithms</c>. Passed explicitly because
    /// both SK services require being told which hash they are signing.
    /// </param>
    /// <returns>
    /// RSA: a PKCS#1 v1.5 signature. ECDSA: raw <c>r‖s</c>, NOT DER — this is what .NET produces
    /// and what both SK services return.
    /// </returns>
    /// <param name="cancellationToken">Cancels a session that has not yet produced a signature.</param>
    Task<byte[]> SignDigestAsync(
        byte[] digest,
        string digestAlgorithm,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// An <see cref="IDigestSigner"/> backed by a local certificate with a private key — the test and
/// sample implementation.
/// </summary>
// Local key signer. Keeps signing testable with no network (TestPki makes fresh RSA-2048 and
// P-256/P-384 chains per run, nothing checked in).
public sealed class X509DigestSigner : IDigestSigner
{
    private readonly X509Certificate2 _certificate;

    /// <param name="certificate">Must carry a usable private key.</param>
    /// <exception cref="CertificateHasNoPrivateKeyException"><paramref name="certificate"/> has no private key.</exception>
    public X509DigestSigner(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
        {
            throw new CertificateHasNoPrivateKeyException(
                $"Certificate '{certificate.Subject}' has no private key attached. X509DigestSigner needs " +
                "a full certificate+key pair (e.g. loaded from a PFX/PKCS#12), not a public-only certificate.");
        }

        _certificate = certificate;
    }

    /// <inheritdoc />
    public X509Certificate2 Certificate => _certificate;

    /// <inheritdoc />
    // No I/O, so Task.FromResult.
    public Task<byte[]> SignDigestAsync(
        byte[] digest,
        string digestAlgorithm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(digest);
        ArgumentNullException.ThrowIfNull(digestAlgorithm);
        cancellationToken.ThrowIfCancellationRequested();

        var hashAlgorithmName = DigestAlgorithms.ToHashAlgorithmName(digestAlgorithm);

        // RSA is PKCS#1 v1.5, not PSS (see XadesConstants). ECDSA: SignHash's default IEEE P1363
        // raw r||s is what XAdES wants.
        byte[] signatureValue;
        if (_certificate.GetRSAPrivateKey() is { } rsa)
        {
            signatureValue = rsa.SignHash(digest, hashAlgorithmName, RSASignaturePadding.Pkcs1);
        }
        else if (_certificate.GetECDsaPrivateKey() is { } ecdsa)
        {
            signatureValue = ecdsa.SignHash(digest);
        }
        else
        {
            throw new NotSupportedException(
                $"Certificate '{_certificate.Subject}' has neither an RSA nor an ECDSA private key.");
        }

        return Task.FromResult(signatureValue);
    }
}

/// <summary>
/// Maps a <c>ds:DigestMethod</c>/<c>PendingSignature.DigestAlgorithm</c> URI to the
/// <see cref="HashAlgorithmName"/> the BCL crypto APIs want — the same lookup
/// <see cref="X509DigestSigner"/> and <c>SignatureBuilder.FinalizeAsync</c> both need,
/// kept in one place so they can't disagree.
/// </summary>
internal static class DigestAlgorithms
{
    public static HashAlgorithmName ToHashAlgorithmName(string digestAlgorithmUri) =>
        digestAlgorithmUri switch
        {
            XadesConstants.Algorithms.Sha256 => HashAlgorithmName.SHA256,
            XadesConstants.Algorithms.Sha384 => HashAlgorithmName.SHA384,
            XadesConstants.Algorithms.Sha512 => HashAlgorithmName.SHA512,
            _ => throw new NotSupportedException($"Digest algorithm '{digestAlgorithmUri}' is not supported."),
        };
}
