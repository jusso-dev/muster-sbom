using System.Text.Encodings.Web;
using System.Text.Json;

namespace SbomTracker.Api.Security;

/// <summary>
/// Escapes untrusted text for embedding inside a JSON string literal in audit-log details.
/// Uses JsonEncodedText (AOT-safe, no reflection) so quotes, backslashes and control
/// characters can never break out of the value or forge extra keys.
/// </summary>
public static class AuditJson
{
    public static string S(string? value) =>
        JsonEncodedText.Encode(value ?? string.Empty, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).ToString();
}
