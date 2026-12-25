using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

internal sealed class SqliteTestDatabase<TDbContext> : IAsyncDisposable
   where TDbContext : DbContext
{
   private readonly SqliteConnection _connection;
   private readonly Func<DbContextOptions<TDbContext>, TDbContext> _creator;
   private readonly DbContextOptions<TDbContext> _options;

   private SqliteTestDatabase(
      SqliteConnection connection,
      DbContextOptions<TDbContext> options,
      Func<DbContextOptions<TDbContext>, TDbContext> creator)
   {
      _connection = connection;
      _options = options;
      _creator = creator;
      Factory = new SimpleFactory(options, creator);
   }

   public IDbContextFactory<TDbContext> Factory { get; }

   public SqliteConnection Connection => _connection;

   public static async Task<SqliteTestDatabase<TDbContext>> CreateAsync(
      Func<DbContextOptions<TDbContext>, TDbContext> creator)
   {
      var connection = new SqliteConnection("DataSource=:memory:");
      await connection.OpenAsync().ConfigureAwait(false);

      var options = new DbContextOptionsBuilder<TDbContext>()
         .UseSqlite(connection)
         .Options;

      await using (var db = creator(options))
      {
         await db.Database.EnsureCreatedAsync().ConfigureAwait(false);
      }

      return new SqliteTestDatabase<TDbContext>(connection, options, creator);
   }

   public TDbContext CreateDbContext()
      => _creator(_options);

   public ValueTask DisposeAsync()
      => _connection.DisposeAsync();

   private sealed class SimpleFactory(
      DbContextOptions<TDbContext> options,
      Func<DbContextOptions<TDbContext>, TDbContext> creator) : IDbContextFactory<TDbContext>
   {
      public TDbContext CreateDbContext()
         => creator(options);
   }
}
