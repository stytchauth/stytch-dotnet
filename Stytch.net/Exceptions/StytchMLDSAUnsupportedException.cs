using System;

namespace Stytch.net.Exceptions
{
    public class StytchMLDSAUnsupportedException : Exception
    {
        public StytchMLDSAUnsupportedException()
            : base("This JWT is signed with ML-DSA-44, which this runtime cannot verify. " +
                   "Verifying ML-DSA-44 needs a runtime where System.Security.Cryptography.MLDsa.IsSupported is true, " +
                   "such as .NET 10 or later on Linux with OpenSSL 3.5 or later. " +
                   ".NET 8 and macOS do not support it. See the Stytch.net README.")
        {
        }
    }
}
