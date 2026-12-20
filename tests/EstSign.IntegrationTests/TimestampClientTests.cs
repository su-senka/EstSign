using System.Security.Cryptography;
using EstSign.Core.Timestamping;
using Xunit;

namespace EstSign.IntegrationTests;

/// <summary>
/// Live round trip against SK's demo TSA. Requires <c>SK_DEMO_OPT_IN=1</c>;
/// otherwise skipped, not failed — see <see cref="SkDemoFactAttribute"/>. The offline coverage of
/// the envelope-parsing/verification logic itself lives in
/// <c>EstSign.Core.Tests.Timestamping.Rfc3161TimestampClientTests</c>, against a recorded fixture.
/// </summary>
public class TimestampClientTests
{
    [SkDemoFact]
    public async Task GetTimestampAsync_AgainstDemoTsa_ReturnsVerifiedToken()
    {
        var digest = SHA256.HashData("EstSign TSA live integration test"u8);

        using var httpClient = new HttpClient();
        var client = new Rfc3161TimestampClient(httpClient);

        // GetTimestampAsync throws if the imprint, signature or nonce is wrong, so a result means
        // all three passed.
        var result = await client.GetTimestampAsync(digest, HashAlgorithmName.SHA256);

        Assert.NotEmpty(result.RawToken);
        Assert.Equal(digest, result.Token.TokenInfo.GetMessageHash().ToArray());
    }
}
