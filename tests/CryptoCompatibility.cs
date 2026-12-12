using System;
using System.Diagnostics;
using System.Security.Cryptography;
internal static class CryptoCompatibility
{
    public static void Main()
    {
        Stopwatch timer = Stopwatch.StartNew();
        using (Rfc2898DeriveBytes derive = new Rfc2898DeriveBytes("842951", new byte[16], 210000, HashAlgorithmName.SHA256))
        {
            byte[] result = derive.GetBytes(32);
            Console.WriteLine("Framework built-in PBKDF2-SHA256: " + result.Length + " bytes; " + timer.ElapsedMilliseconds + "ms");
        }
    }
}
