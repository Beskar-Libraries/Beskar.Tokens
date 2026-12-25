namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

internal sealed class EfTestClock(DateTimeOffset startUtc) : TimeProvider
{
   private DateTimeOffset _utcNow = startUtc;

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);
}
