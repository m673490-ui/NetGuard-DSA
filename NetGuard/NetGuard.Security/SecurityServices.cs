using System.Security.Cryptography;
using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.DSA;

namespace NetGuard.Security;

public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    private const int Iterations = 120_000;
    private const int KeyLengthBytes = 32;

    public (string HashBase64, string SaltBase64) HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeyLengthBytes);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public bool VerifyPassword(string password, string storedHashBase64, string storedSaltBase64)
    {
        byte[] salt = Convert.FromBase64String(storedSaltBase64);
        byte[] expected = Convert.FromBase64String(storedHashBase64);
        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeyLengthBytes);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    public static bool ValidateStrength(string password, out string reason)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 10)
        {
            reason = "Password must be at least 10 characters long.";
            return false;
        }
        if (!password.Any(char.IsUpper) || !password.Any(char.IsLower) || !password.Any(char.IsDigit))
        {
            reason = "Password must contain uppercase, lowercase, and numeric characters.";
            return false;
        }
        reason = string.Empty;
        return true;
    }
}

public sealed class RbacAuthorizationService : IRbacAuthorizationService
{
    private static readonly IReadOnlyDictionary<UserRole, HashSet<string>> Permissions =
        new Dictionary<UserRole, HashSet<string>>
        {
            [UserRole.Admin] = new(StringComparer.OrdinalIgnoreCase)
            {
                "view_dashboard", "run_simulation", "import_csv", "manage_alerts", "manage_rules", "manage_users", "manage_backups", "change_settings"
            },
            [UserRole.Analyst] = new(StringComparer.OrdinalIgnoreCase)
            {
                "view_dashboard", "run_simulation", "import_csv", "manage_alerts", "manage_rules"
            },
            [UserRole.Viewer] = new(StringComparer.OrdinalIgnoreCase)
            {
                "view_dashboard"
            }
        };

    public bool CanPerform(UserRole role, string permission)
        => Permissions.TryGetValue(role, out var set) && set.Contains(permission);
}

public sealed class AuthenticationService
{
    private readonly IPasswordHasher _hasher;
    private readonly Dictionary<string, UserAccount> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly CustomLinkedList<AuditLogEntry> _auditTrail = new(1500);

    public AuthenticationService(IPasswordHasher hasher)
    {
        _hasher = hasher;
    }

    public IReadOnlyCollection<UserAccount> Accounts => _users.Values;
    public IReadOnlyList<AuditLogEntry> GetAuditTrail() => _auditTrail.ToListNewestFirst();

    public (bool Ok, string Error, UserAccount? Account) RegisterUser(
        string username,
        string displayName,
        string email,
        string password,
        UserRole requestedRole = UserRole.Analyst)
    {
        if (string.IsNullOrWhiteSpace(username) || _users.ContainsKey(username))
        {
            return (false, "Username is invalid or already exists.", null);
        }

        if (!Pbkdf2PasswordHasher.ValidateStrength(password, out var strengthError))
        {
            return (false, strengthError, null);
        }

        bool isInitialAdmin = _users.Count == 0;
        var (hash, salt) = _hasher.HashPassword(password);
        var account = new UserAccount
        {
            Id = $"usr-{Guid.NewGuid():N}",
            Username = username.Trim(),
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? username.Trim() : displayName.Trim(),
            Email = email.Trim(),
            Role = isInitialAdmin ? UserRole.Admin : requestedRole,
            PasswordHash = hash,
            Salt = salt,
            Approved = isInitialAdmin,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _users[account.Username] = account;
        _auditTrail.AddLast(new AuditLogEntry(
            $"aud-{Guid.NewGuid():N}", DateTimeOffset.UtcNow, account.Username, account.Role,
            isInitialAdmin ? "InitialAdminCreated" : "UserRegisteredPendingApproval",
            $"Account {account.Username} created (Approved={account.Approved})."));

        return (true, string.Empty, account);
    }

    public (bool Ok, string Error, UserAccount? Account) Authenticate(string username, string password)
    {
        if (!_users.TryGetValue(username.Trim(), out var account))
        {
            return (false, "Invalid username or password.", null);
        }

        if (account.LockedUntil.HasValue && account.LockedUntil.Value > DateTimeOffset.UtcNow)
        {
            return (false, $"Account locked until {account.LockedUntil.Value:HH:mm:ss} UTC due to failed sign-in attempts.", null);
        }

        if (!_hasher.VerifyPassword(password, account.PasswordHash, account.Salt))
        {
            account.FailedAttempts++;
            if (account.FailedAttempts >= 5)
            {
                account.LockedUntil = DateTimeOffset.UtcNow.AddMinutes(15);
            }
            _auditTrail.AddLast(new AuditLogEntry(
                $"aud-{Guid.NewGuid():N}", DateTimeOffset.UtcNow, account.Username, account.Role,
                "SignInFailed", $"Attempt {account.FailedAttempts}/5 failed."));
            return (false, "Invalid username or password.", null);
        }

        if (!account.Approved)
        {
            return (false, "Account is pending Administrator approval.", null);
        }

        account.FailedAttempts = 0;
        account.LockedUntil = null;
        _auditTrail.AddLast(new AuditLogEntry(
            $"aud-{Guid.NewGuid():N}", DateTimeOffset.UtcNow, account.Username, account.Role,
            "SignInSuccess", "Authenticated via PBKDF2-SHA256."));
        return (true, string.Empty, account);
    }

    public void ApproveUser(string actorUsername, string targetUsername, UserRole assignedRole)
    {
        if (_users.TryGetValue(targetUsername, out var target))
        {
            target.Approved = true;
            target.Role = assignedRole;
            _auditTrail.AddLast(new AuditLogEntry(
                $"aud-{Guid.NewGuid():N}", DateTimeOffset.UtcNow, actorUsername, UserRole.Admin,
                "UserApproved", $"Approved {targetUsername} as {assignedRole}."));
        }
    }
}
