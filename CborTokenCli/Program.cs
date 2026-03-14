using System.Security.Cryptography;
using CborTokenCli;
using Microsoft.IdentityModel.Tokens;

var key = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256);
var cwtDescriptor = new CwtDescriptor
{
    Issuer = "https://idp.authserver.dk",
    Subject = Guid.NewGuid().ToString(),
    Audiences = ["https://api.authserver.dk"],
    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
    NotBefore = DateTimeOffset.UtcNow,
    IssuedAt = DateTimeOffset.UtcNow,
    CwtId = Guid.NewGuid().ToString(),
    SigningCredentials = signingCredentials
};

var handler = new CborWebTokenHandler();
var token = handler.CreateToken(cwtDescriptor);
Console.WriteLine($"Token generated: {token}");