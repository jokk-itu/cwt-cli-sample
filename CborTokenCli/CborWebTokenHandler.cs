using System.Formats.Cbor;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace CborTokenCli;

public class CborWebTokenHandler
{
    /// <summary>
    /// Creates a CBOR web token.
    /// </summary>
    /// <param name="cwtDescriptor"></param>
    /// <returns>The token as base64 encoded.</returns>
    public string CreateToken(CwtDescriptor cwtDescriptor)
    {
        var payload = CreatePayload(cwtDescriptor);
        var protectedHeader = CreateProtectedHeader(cwtDescriptor);
        var unprotectedHeader = CreateUnprotectedHeader(cwtDescriptor);
        var signature = CreateSignature(cwtDescriptor, payload, protectedHeader);

        var cwtWriter = new CborWriter(CborConformanceMode.Canonical);
        cwtWriter.WriteStartArray(signature.Length == 0 ? 3 : 4);
        cwtWriter.WriteByteString(protectedHeader);
        cwtWriter.WriteByteString(unprotectedHeader);
        cwtWriter.WriteByteString(payload);
        if (signature.Length > 0)
        {
            cwtWriter.WriteByteString(signature);
        }
        cwtWriter.WriteEndArray();

        return Convert.ToBase64String(cwtWriter.Encode());
    }

    private static byte[] CreatePayload(CwtDescriptor cwtDescriptor)
    {
        var payloadWriter = new CborWriter(CborConformanceMode.Canonical);

        var hasIssuer = !string.IsNullOrEmpty(cwtDescriptor.Issuer);
        var hasSubject = !string.IsNullOrEmpty(cwtDescriptor.Subject);
        var hasAudience = cwtDescriptor.Audiences.Any();
        var hasExpiresAt = cwtDescriptor.ExpiresAt.HasValue;
        var hasNotBefore = cwtDescriptor.NotBefore.HasValue;
        var hasIssuedAt = cwtDescriptor.IssuedAt.HasValue;
        var hasCwtId = !string.IsNullOrEmpty(cwtDescriptor.CwtId);

        var mapCount = 0;
        if (hasIssuer) ++mapCount;
        if (hasSubject) ++mapCount;
        if (hasAudience) ++mapCount;
        if (hasExpiresAt) ++mapCount;
        if (hasNotBefore) ++mapCount;
        if (hasIssuedAt) ++mapCount;
        if (hasCwtId) ++mapCount;

        payloadWriter.WriteStartMap(mapCount + cwtDescriptor.AdditionalPayloadClaims.Count);

        if (hasIssuedAt)
        {
            payloadWriter.WriteInt32(CwtConstants.IssuerKey);
            payloadWriter.WriteTextString(cwtDescriptor.Issuer!);
        }

        if (hasSubject)
        {
            payloadWriter.WriteInt32(CwtConstants.SubjectKey);
            payloadWriter.WriteTextString(cwtDescriptor.Subject!);
        }

        if (hasAudience)
        {
            payloadWriter.WriteInt32(CwtConstants.AudienceKey);

            if (cwtDescriptor.Audiences.Count == 1)
            {
                payloadWriter.WriteTextString(cwtDescriptor.Audiences.ElementAt(0));
            }
            else
            {
                payloadWriter.WriteStartArray(cwtDescriptor.Audiences.Count);
                foreach (var audience in cwtDescriptor.Audiences)
                {
                    payloadWriter.WriteTextString(audience);
                }
                payloadWriter.WriteEndArray();
            }
        }

        if (hasExpiresAt)
        {
            payloadWriter.WriteInt32(CwtConstants.ExpiresAtKey);
            payloadWriter.WriteInt64(cwtDescriptor.ExpiresAt!.Value.ToUnixTimeSeconds());
        }

        if (hasNotBefore)
        {
            payloadWriter.WriteInt32(CwtConstants.NotBeforeKey);
            payloadWriter.WriteInt64(cwtDescriptor.NotBefore!.Value.ToUnixTimeSeconds());
        }

        if (hasIssuedAt)
        {
            payloadWriter.WriteInt32(CwtConstants.IssuedAtKey);
            payloadWriter.WriteInt64(cwtDescriptor.IssuedAt!.Value.ToUnixTimeSeconds());
        }

        if (hasCwtId)
        {
            payloadWriter.WriteInt32(CwtConstants.CtiKey); 
            payloadWriter.WriteByteString(Encoding.UTF8.GetBytes(cwtDescriptor.CwtId!));
        }

        WriteAdditionalClaims(payloadWriter, cwtDescriptor.AdditionalPayloadClaims);

        payloadWriter.WriteEndMap();

        return payloadWriter.Encode();
    }

    private static byte[] CreateProtectedHeader(CwtDescriptor cwtDescriptor)
    {
        var protectedHeaderWriter = new CborWriter(CborConformanceMode.Canonical);

        var hasAlgorithm = !string.IsNullOrEmpty(cwtDescriptor.SigningCredentials?.Algorithm);

        var mapCount = 0;
        if (hasAlgorithm) ++mapCount;

        protectedHeaderWriter.WriteStartMap(mapCount + cwtDescriptor.AdditionalProtectedHeaderClaims.Count);

        if (hasAlgorithm)
        {
            protectedHeaderWriter.WriteInt32(CwtConstants.AlgorithmKey);
            protectedHeaderWriter.WriteInt32(-7); // TODO
        }

        WriteAdditionalClaims(protectedHeaderWriter, cwtDescriptor.AdditionalProtectedHeaderClaims);

        protectedHeaderWriter.WriteEndMap();
        return protectedHeaderWriter.Encode();
    }

    private static byte[] CreateUnprotectedHeader(CwtDescriptor cwtDescriptor)
    {
        var protectedHeaderWriter = new CborWriter(CborConformanceMode.Canonical);

        var hasKeyIdentifier = !string.IsNullOrEmpty(cwtDescriptor.SigningCredentials?.Kid);

        var mapCount = 0;
        if (hasKeyIdentifier) ++mapCount;

        protectedHeaderWriter.WriteStartMap(mapCount + cwtDescriptor.AdditionalUnprotectedHeaderClaims.Count);

        if (hasKeyIdentifier)
        {
            protectedHeaderWriter.WriteInt32(CwtConstants.KeyIdentifierKey);
            protectedHeaderWriter.WriteByteString(Encoding.UTF8.GetBytes(cwtDescriptor.SigningCredentials!.Kid));
        }

        WriteAdditionalClaims(protectedHeaderWriter, cwtDescriptor.AdditionalUnprotectedHeaderClaims);

        protectedHeaderWriter.WriteEndMap();
        return protectedHeaderWriter.Encode();
    }

    private static byte[] CreateSignature(CwtDescriptor cwtDescriptor, byte[] payload, byte[] protectedHeader)
    {
        if (cwtDescriptor.SigningCredentials is null)
        {
            return [];
        }

        var signingCredentials = cwtDescriptor.SigningCredentials;
        signingCredentials.CryptoProviderFactory ??= new CryptoProviderFactory();

        var signatureWriter = new CborWriter(CborConformanceMode.Canonical);

        signatureWriter.WriteStartArray(4);
        signatureWriter.WriteTextString(CwtConstants.CoseSign1Context);
        signatureWriter.WriteByteString(protectedHeader);
        signatureWriter.WriteByteString(Array.Empty<byte>()); // external_aad (empty byte string default)
        signatureWriter.WriteByteString(payload);
        signatureWriter.WriteEndArray();

        var signatureProvider = signingCredentials.CryptoProviderFactory
            .CreateForSigning(signingCredentials.Key, signingCredentials.Algorithm);

        return signatureProvider.Sign(signatureWriter.Encode());
    }

    private static void WriteAdditionalClaims(CborWriter writer, IReadOnlyDictionary<string, object> claims)
    {
        foreach (var (key, value) in claims)
        {
            if (int.TryParse(key, out var keyAsInt))
            {
                writer.WriteInt32(keyAsInt);
            }
            else
            {
                writer.WriteTextString(key);
            }

            switch (value)
            {
                case byte[] b:
                    writer.WriteByteString(b);
                    break;
                case string s:
                    writer.WriteTextString(s);
                    break;
                case int i:
                    writer.WriteInt32(i);
                    break;
                case long l:
                    writer.WriteInt64(l);
                    break;
                case bool b:
                    writer.WriteBoolean(b);
                    break;
                default:
                    throw new InvalidOperationException($"Unsupported claim type: {value.GetType()}");
            }
        }
    }
}