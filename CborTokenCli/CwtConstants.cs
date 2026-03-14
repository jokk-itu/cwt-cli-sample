namespace CborTokenCli;

// https://datatracker.ietf.org/doc/html/rfc8392
// https://datatracker.ietf.org/doc/html/rfc9597
// https://datatracker.ietf.org/doc/html/rfc9596
// https://www.iana.org/assignments/cwt/cwt.xhtml
// https://www.iana.org/assignments/cose/cose.xhtml
internal static class CwtConstants
{
    // COSE payload keys
    public const int IssuerKey = 1;
    public const int SubjectKey = 2;
    public const int AudienceKey = 3;
    public const int ExpiresAtKey = 4;
    public const int NotBeforeKey = 5;
    public const int IssuedAtKey = 6;
    public const int CtiKey = 7;
    public const int ConfirmationKey = 8;
    public const int ScopeKey = 9;

    // COSE protected header keys
    public const int AlgorithmKey = 1;
    public const int TypeKey = 16;

    // COSE unprotected header keys
    public const int KeyIdentifierKey = 4;

    // COSE context strings
    public const string CoseSign1Context = "Signature1";
}