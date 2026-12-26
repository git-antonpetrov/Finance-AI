using System.Globalization;

namespace FinancialAdmin.Desktop;

/// <summary>Хранит только код локали в пользовательском каталоге приложения.</summary>
internal static class LanguagePreference
{
    private static string FileName()
    {
        var folder = Environment.GetEnvironmentVariable(OperatingSystem.IsWindows() ? "APPDATA" : "XDG_CONFIG_HOME");
        if (!Path.IsPathFullyQualified(folder ?? ""))
            folder = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(folder)) throw new IOException();
        var current = Path.Combine(folder, "Finance-AI", "desktop", "language");
        var previous = Path.Combine(folder, "Financial-AI-Agent", "desktop", "language");
        return File.Exists(current) || !File.Exists(previous) ? current : previous;
    }

    internal static bool Read()
    {
        bool fallback = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "en";
        try
        {
            using var reader = File.OpenText(FileName());
            Span<char> code = stackalloc char[3];
            if (reader.ReadBlock(code) != 2) return fallback;
            return code[..2] switch { "en" => true, "ru" => false, _ => fallback };
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return fallback; }
    }

    internal static bool Save(bool english)
    {
        try
        {
            var file = FileName();
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, english ? "en" : "ru");
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }
}
