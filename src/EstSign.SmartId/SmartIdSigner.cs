using System.Security.Cryptography.X509Certificates;
using EstSign.Core.Signing;

namespace EstSign.SmartId;

/// <summary>
/// An <see cref="IDigestSigner"/> backed by a Smart-ID session.
/// </summary>
// IDigestSigner over a Smart-ID session, so this just works:
//
//     await container.SignAsync(new SmartIdSigner(client, documentNumber, certificate));
//
// Nothing in Core knows about Smart-ID. The flow:
// 1. GetSignerCertificateAsync(documentNumber). The cert has to be known before Prepare, the
// signature covers it.
// 2. SignatureBuilder.Prepare gives the digest. No key.
// 3. SignDigestAsync long-polls until the user answers, hence the CancellationToken.
// 4. FinalizeAsync inserts the value and verifies it again, which would catch e.g. a PSS signature
// right away instead of a container that fails validation later.
public sealed class SmartIdSigner : IDigestSigner
{
    private readonly SmartIdClient _client;
    private readonly string _documentNumber;
    private readonly X509Certificate2 _certificate;

    /// <param name="client">A configured <see cref="SmartIdClient"/>.</param>
    /// <param name="documentNumber">
    /// The same document number passed to <see cref="SmartIdClient.GetSignerCertificateAsync"/>.
    /// </param>
    /// <param name="certificate">
    /// From <see cref="SmartIdClient.GetSignerCertificateAsync"/> — the certificate fetch must
    /// have completed first.
    /// </param>
    public SmartIdSigner(SmartIdClient client, string documentNumber, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(documentNumber);
        ArgumentNullException.ThrowIfNull(certificate);

        _client = client;
        _documentNumber = documentNumber;
        _certificate = certificate;
    }

    /// <inheritdoc />
    public X509Certificate2 Certificate => _certificate;

    /// <summary>
    /// Reports the Smart-ID verification code as it comes back from the server,
    /// via the standard .NET progress-reporting pattern, so a caller can show it to the user
    /// before they approve. Set before calling <see cref="SignDigestAsync"/>, read for the
    /// duration of that call.
    /// </summary>
    public IProgress<string>? VerificationCode { get; set; }

    /// <summary>
    /// Text shown to the user in the Smart-ID app's consent screen while they approve. Truncated
    /// to 60 characters by <see cref="SmartIdClient"/>.
    /// </summary>
    public string DisplayText { get; set; } = "Sign document";

    /// <inheritdoc />
    // Really async, unlike X509DigestSigner, it opens a session and long-polls.
    public Task<byte[]> SignDigestAsync(
        byte[] digest,
        string digestAlgorithm,
        CancellationToken cancellationToken = default) =>
        _client.SignDigestAsync(
            _documentNumber, _certificate, digest, digestAlgorithm,
            VerificationCode, DisplayText, cancellationToken);
}
