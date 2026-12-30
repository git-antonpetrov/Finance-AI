using FinanceAI.Core.Transport;
using System.Security.Cryptography;
using System.Text;

namespace FinanceAI;

// В SecureStorage хранится только ключ. Тело сообщения может превышать лимит значения Windows.
internal sealed class ProtectedStore : IProtectedStore
{
    private readonly SemaphoreSlim gate = new(1);

    private static string PathFor(string name) =>
        Path.Combine(FileSystem.Current.AppDataDirectory, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name))));

    private static async Task<AesGcm> OpenAsync(bool create)
    {
        const string slot = "financeai-storage-v1";
        var value = await SecureStorage.Default.GetAsync(slot);
        if (value == null && !create)
            throw new CryptographicException();
        if (value == null)
        {
            value = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            await SecureStorage.Default.SetAsync(slot, value);
        }
        byte[] key = Convert.FromBase64String(value);
        try { return new AesGcm(key, 16); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task<byte[]?> ReadAsync(string name)
    {
        await gate.WaitAsync();
        try
        {
            string path = PathFor(name);
            if (!File.Exists(path))
                return null;
            byte[] blob = await File.ReadAllBytesAsync(path);
            if (blob.Length < 28)
                throw new CryptographicException();
            using var aes = await OpenAsync(false);
            byte[] data = new byte[blob.Length - 28];
            aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), data, Encoding.UTF8.GetBytes(name));
            return data;
        }
        finally { gate.Release(); }
    }

    public async Task WriteAsync(string name, byte[]? data)
    {
        await gate.WaitAsync();
        try
        {
            string path = PathFor(name);
            File.Delete(path + ".tmp");
            if (data == null)
            {
                File.Delete(path);
                return;
            }
            using var aes = await OpenAsync(true);
            byte[] blob = new byte[28 + data.Length];
            RandomNumberGenerator.Fill(blob.AsSpan(0, 12));
            aes.Encrypt(blob.AsSpan(0, 12), data, blob.AsSpan(28), blob.AsSpan(12, 16), Encoding.UTF8.GetBytes(name));
            await File.WriteAllBytesAsync(path + ".tmp", blob);
            File.Move(path + ".tmp", path, true);
        }
        finally { gate.Release(); }
    }
}
