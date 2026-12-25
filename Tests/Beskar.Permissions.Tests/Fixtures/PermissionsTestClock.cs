namespace Beskar.Permissions.Tests.Fixtures;

internal sealed class PermissionsTestClock(DateTimeOffset start) : TimeProvider
{
   private DateTimeOffset _utcNow = start;

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);
}
