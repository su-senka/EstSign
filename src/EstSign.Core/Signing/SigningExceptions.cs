namespace EstSign.Core.Signing;

/// <summary>
/// A certificate passed to <see cref="X509DigestSigner"/> has no private key attached — only the
/// public certificate was loaded (e.g. from a <c>.cer</c> file or <c>ds:KeyInfo</c>), not a full
/// certificate+key pair such as a PFX/PKCS#12.
/// </summary>
public sealed class CertificateHasNoPrivateKeyException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public CertificateHasNoPrivateKeyException(string message) : base(message)
    {
    }
}

/// <summary>
/// <see cref="SignatureBuilder.FinalizeAsync"/> verified the inserted signature value against the
/// digest and embedded certificate, and it did not check out. This is the safety net the build
/// plan calls out explicitly: handing back a signature that was never verified, in a security
/// library, is how a crypto bug reaches a public post. Means either the wrong key signed the
/// digest, or something was tampered with between <c>Prepare</c> and <c>FinalizeAsync</c>.
/// </summary>
public sealed class SignatureVerificationFailedException : EstSignException
{
    /// <param name="message">What went wrong, phrased for the caller rather than for a log.</param>
    public SignatureVerificationFailedException(string message) : base(message)
    {
    }
}
