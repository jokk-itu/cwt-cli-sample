using Microsoft.IdentityModel.Tokens;

namespace CborTokenCli;

public class CwtDescriptor
{
    public string? Issuer { get; set; }
    public string? Subject { get; set; }
    public IReadOnlyCollection<string> Audiences { get; set; } = new List<string>();
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? IssuedAt { get; set; }
    public string? CwtId { get; set; }
    public IReadOnlyDictionary<string, object> AdditionalPayloadClaims { get; set; } = new Dictionary<string, object>();
    public IReadOnlyDictionary<string, object> AdditionalProtectedHeaderClaims { get; set; } = new Dictionary<string, object>();
    public IReadOnlyDictionary<string, object> AdditionalUnprotectedHeaderClaims { get; set; } = new Dictionary<string, object>();
    public SigningCredentials? SigningCredentials { get; set; }
    public EncryptingCredentials? EncryptionCredentials { get; set; }
}