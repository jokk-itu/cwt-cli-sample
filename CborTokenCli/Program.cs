using System.Security.Cryptography;
using System.Formats.Cbor;
using System.Text;

var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

// =========================
// CWT Claims Set (CBOR Map)
// =========================
var payloadWriter = new CborWriter();

payloadWriter.WriteStartMap(7);

payloadWriter.WriteInt32(1); // iss
payloadWriter.WriteTextString("https://idp.authserver.dk");

payloadWriter.WriteInt32(2); // sub
payloadWriter.WriteTextString(Guid.NewGuid().ToString());

payloadWriter.WriteInt32(3); // aud
payloadWriter.WriteTextString("https://api.authserver.dk");

payloadWriter.WriteInt32(4); // exp
payloadWriter.WriteInt64(now + 300); // 5 minutes

payloadWriter.WriteInt32(5); // nbf
payloadWriter.WriteInt64(now);

payloadWriter.WriteInt32(6); // iat
payloadWriter.WriteInt64(now);

payloadWriter.WriteInt32(7); // cti
payloadWriter.WriteByteString(Encoding.UTF8.GetBytes(Guid.NewGuid().ToString()));

payloadWriter.WriteEndMap();

byte[] payload = payloadWriter.Encode();

// =========================
// Protected COSE header
// { 1 : -7 } => alg ES256
// =========================
var protectedWriter = new CborWriter();

protectedWriter.WriteStartMap(1);
protectedWriter.WriteInt32(1);   // alg
protectedWriter.WriteInt32(-7);  // ES256
protectedWriter.WriteEndMap();

byte[] protectedHeader = protectedWriter.Encode();

// =========================
// Sig_structure
// =========================
var sigWriter = new CborWriter();

sigWriter.WriteStartArray(4);
sigWriter.WriteTextString("Signature1"); // context text string COSE_Sign1
sigWriter.WriteByteString(protectedHeader);
sigWriter.WriteByteString(Array.Empty<byte>()); // external supplied data (empty byte string default)
sigWriter.WriteByteString(payload);
sigWriter.WriteEndArray();

byte[] toBeSigned = sigWriter.Encode();

// =========================
// Sign with ECDSA P-256
// =========================
byte[] signature = key.SignData(toBeSigned, HashAlgorithmName.SHA256);

// =========================
// Build COSE_Sign1 object
// =========================
var coseWriter = new CborWriter();

coseWriter.WriteStartArray(4);

coseWriter.WriteByteString(protectedHeader);

// =========================
// Unprotected COSE header
// { 2 : bstr } => kid Guid
// =========================
coseWriter.WriteStartMap(1); // unprotected header
coseWriter.WriteInt32(4);   // kid
coseWriter.WriteByteString(Encoding.UTF8.GetBytes(Guid.NewGuid().ToString())); // value of Kid
coseWriter.WriteEndMap();

coseWriter.WriteByteString(payload);

coseWriter.WriteByteString(signature);

coseWriter.WriteEndArray();

var encodedToken = coseWriter.Encode();

var base64Token = Convert.ToBase64String(encodedToken);

Console.WriteLine(base64Token);