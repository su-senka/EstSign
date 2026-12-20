using System.Text;
using System.Text.Json;

namespace EstSign.Siva;

/// <summary>
/// A thin REST client for SiVa, the Estonian signature validation service.
/// </summary>
// Client for SiVa, our test oracle.
//
// siva-demo.eesti.ee is behind a Cloudflare challenge and 403s anything that isn't a browser
// (checked with curl and HttpClient), so BaseUrl defaults to a local SiVa from scripts/siva-up.sh. Context path is
// "/", not "/v3":
//
//     ./scripts/siva-up.sh
//     POST http://localhost:8080/validate
//     GET  http://localhost:8080/monitoring/health
//
// The wire shapes were checked against the real service, the docs miss some of it. See
// SivaWireModels.
public sealed class SivaClient
{
    /// <summary>Local SiVa, as started by <c>scripts/siva-up.sh</c>. See the note above on why this, not the hosted demo.</summary>
    public const string DefaultBaseUrl = "http://localhost:8080";

    /// <summary>The default validation policy; SiVa falls back to it when none is given.</summary>
    public const string DefaultSignaturePolicy = "POLv4";

    private readonly HttpClient _httpClient;
    private readonly string _baseUrl;

    /// <param name="httpClient">
    /// Injected, never created here — mirrors the plan's requirement for the timestamp and OCSP
    /// clients (tests inject recorded responses), and keeps this usable from
    /// <c>IHttpClientFactory</c>.
    /// </param>
    /// <param name="baseUrl">Defaults to <see cref="DefaultBaseUrl"/>.</param>
    public SivaClient(HttpClient httpClient, string? baseUrl = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
        _baseUrl = (baseUrl ?? DefaultBaseUrl).TrimEnd('/');
    }

    /// <summary>
    /// POSTs a container to SiVa and returns its verdict.
    /// </summary>
    /// <param name="container">The container bytes; base64-encoded into the request body.</param>
    /// <param name="filename">
    /// SiVa uses the extension to pick a validator, so this must carry a real one
    /// (<c>.asice</c> / <c>.bdoc</c>) — not a placeholder.
    /// </param>
    /// <param name="signaturePolicy">Defaults to <see cref="DefaultSignaturePolicy"/>.</param>
    /// <param name="cancellationToken">Cancels the HTTP call.</param>
    /// <exception cref="SivaRequestException">
    /// SiVa rejected the request itself (bad filename extension, unparseable document, ...).
    /// </exception>
    /// <exception cref="SivaProtocolException">
    /// The response body matched neither the success nor the request-rejected shape.
    /// </exception>
    public async Task<SivaValidationReport> ValidateAsync(
        byte[] container,
        string filename,
        string? signaturePolicy = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(filename);

        var request = new SivaRequest(
            Convert.ToBase64String(container),
            filename,
            signaturePolicy ?? DefaultSignaturePolicy);

        var requestJson = JsonSerializer.Serialize(request, SivaJsonContext.Default.SivaRequest);

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, $"{_baseUrl}/validate")
        {
            Content = new StringContent(requestJson, Encoding.UTF8, "application/json"),
        };

        using var httpResponse = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var responseBody = await httpResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        SivaRawResponse? raw;
        try
        {
            raw = JsonSerializer.Deserialize(responseBody, SivaJsonContext.Default.SivaRawResponse);
        }
        catch (JsonException)
        {
            throw new SivaProtocolException(
                $"SiVa's response body was not valid JSON (HTTP {(int)httpResponse.StatusCode}): {Truncate(responseBody)}");
        }

        if (raw is null)
        {
            throw new SivaProtocolException($"SiVa returned an empty response body (HTTP {(int)httpResponse.StatusCode}).");
        }

        if (raw.RequestErrors is { Count: > 0 } requestErrors)
        {
            var messages = string.Join("; ", requestErrors.Select(e => $"{e.Key}: {e.Message}"));
            throw new SivaRequestException($"SiVa rejected the request: {messages}");
        }

        if (raw.ValidationReport is null)
        {
            throw new SivaProtocolException(
                $"SiVa's response had neither 'validationReport' nor 'requestErrors' (HTTP {(int)httpResponse.StatusCode}): {Truncate(responseBody)}");
        }

        var conclusion = raw.ValidationReport.ValidationConclusion;
        var signatures = (conclusion.Signatures ?? [])
            .Select(s => new SivaSignatureReport(
                s.Indication,
                s.SubIndication,
                s.SignatureFormat,
                (s.Errors ?? []).Select(e => e.Content).ToList(),
                (s.Warnings ?? []).Select(w => w.Content).ToList()))
            .ToList();

        return new SivaValidationReport(signatures, conclusion.ValidSignaturesCount, conclusion.SignaturesCount);
    }

    /// <summary>
    /// Probes <c>/monitoring/health</c>. Returns false (never throws) on any connection failure
    /// or unexpected response, so an integration test can skip cleanly rather than fail noisily
    /// when local SiVa is not running.
    /// </summary>
    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync($"{_baseUrl}/monitoring/health", cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return false;
            }

            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("status", out var status) &&
                   status.ValueKind == JsonValueKind.String &&
                   status.GetString() == "UP";
        }
        catch (HttpRequestException)
        {
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string Truncate(string value) => value.Length <= 500 ? value : value[..500] + "...";
}
