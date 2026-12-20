using System.Security.Cryptography.X509Certificates;
using EstSign.Core.Signing;

namespace EstSign.MobileId;

/// <summary>
/// An <see cref="IDigestSigner"/> backed by a Mobile-ID session.
/// </summary>
// IDigestSigner over a Mobile-ID session, nothing more:
//
//     await container.SignAsync(new MobileIdSigner(client, phone, id, certificate),
//                               timestampClient: tsa, ocspClient: ocsp, issuerCertificate: issuer);
//
// First external ECDSA signer (Smart-ID is RSA only) and Core needed no changes. XadesXmlBuilder
// picks ecdsa-sha256 from the key, the raw r||s goes in as is (MobileIdClient converts DER if it
// ever shows up), and FinalizeAsync verifies it. MobileIdDemoTests gets XAdES_BASELINE_LT / TOTAL-PASSED
// from SiVa.
//
// The verification code is computed, not relayed (see MobileIdClient), but it's reported through
// the same IProgress<string> as SmartIdSigner.
public sealed class MobileIdSigner : IDigestSigner
{
    private readonly MobileIdClient _client;
    private readonly string _phoneNumber;
    private readonly string _nationalIdentityNumber;

    /// <param name="client">A configured <see cref="MobileIdClient"/>.</param>
    /// <param name="phoneNumber">The same number passed to <see cref="MobileIdClient.GetSignerCertificateAsync"/>.</param>
    /// <param name="nationalIdentityNumber">The national identity number paired with it.</param>
    /// <param name="certificate">
    /// From <see cref="MobileIdClient.GetSignerCertificateAsync"/> — the certificate fetch must
    /// have completed first.
    /// </param>
    public MobileIdSigner(
        MobileIdClient client,
        string phoneNumber,
        string nationalIdentityNumber,
        X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(phoneNumber);
        ArgumentNullException.ThrowIfNull(nationalIdentityNumber);
        ArgumentNullException.ThrowIfNull(certificate);

        _client = client;
        _phoneNumber = phoneNumber;
        _nationalIdentityNumber = nationalIdentityNumber;
        Certificate = certificate;
    }

    /// <inheritdoc />
    public X509Certificate2 Certificate { get; }

    /// <summary>
    /// Receives the verification code — computed by this library from the digest, not returned by
    /// SK — so a caller can show it to the user before they approve on the phone.
    /// </summary>
    public IProgress<string>? VerificationCode { get; set; }

    /// <summary>Text shown on the user's phone while they approve.</summary>
    public string DisplayText { get; set; } = "Sign document";

    /// <inheritdoc />
    public Task<byte[]> SignDigestAsync(
        byte[] digest,
        string digestAlgorithm,
        CancellationToken cancellationToken = default) =>
        _client.SignDigestAsync(
            _phoneNumber, _nationalIdentityNumber, Certificate, digest, digestAlgorithm,
            VerificationCode, DisplayText, cancellationToken);
}
