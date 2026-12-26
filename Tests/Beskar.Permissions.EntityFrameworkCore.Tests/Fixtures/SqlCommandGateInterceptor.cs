using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Beskar.Permissions.EntityFrameworkCore.Tests.Fixtures;

internal sealed class SqlCommandGateInterceptor : DbCommandInterceptor
{
   private readonly Func<string, bool> _predicate;
   private readonly Func<CancellationToken, ValueTask>? _onMatchedAsync;
   private readonly bool _beforeExecution;
   private int _remainingMatches;

   public SqlCommandGateInterceptor(
      Func<string, bool> predicate,
      Func<CancellationToken, ValueTask>? onMatchedAsync = null,
      int maxMatches = 1,
      bool beforeExecution = false)
   {
      _predicate = predicate;
      _onMatchedAsync = onMatchedAsync;
      _remainingMatches = maxMatches;
      _beforeExecution = beforeExecution;
   }

   public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<DbDataReader> result,
      CancellationToken cancellationToken = default)
   {
      if (_beforeExecution && TryConsumeMatch(command.CommandText) && _onMatchedAsync is not null)
      {
         await _onMatchedAsync(cancellationToken).ConfigureAwait(false);
      }

      return result;
   }

   public override async ValueTask<InterceptionResult> DataReaderClosingAsync(
      DbCommand command,
      DataReaderClosingEventData eventData,
      InterceptionResult result)
   {
      if (!_beforeExecution && TryConsumeMatch(command.CommandText) && _onMatchedAsync is not null)
      {
         await _onMatchedAsync(CancellationToken.None).ConfigureAwait(false);
      }

      return result;
   }

   public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
      DbCommand command,
      CommandEventData eventData,
      InterceptionResult<int> result,
      CancellationToken cancellationToken = default)
   {
      if (_beforeExecution && TryConsumeMatch(command.CommandText) && _onMatchedAsync is not null)
      {
         await _onMatchedAsync(cancellationToken).ConfigureAwait(false);
      }

      return result;
   }

   public override async ValueTask<int> NonQueryExecutedAsync(
      DbCommand command,
      CommandExecutedEventData eventData,
      int result,
      CancellationToken cancellationToken = default)
   {
      if (!_beforeExecution && TryConsumeMatch(command.CommandText) && _onMatchedAsync is not null)
      {
         await _onMatchedAsync(cancellationToken).ConfigureAwait(false);
      }

      return result;
   }

   private bool TryConsumeMatch(string sql)
   {
      if (!_predicate(sql))
      {
         return false;
      }

      while (true)
      {
         var current = Volatile.Read(ref _remainingMatches);

         if (current <= 0)
         {
            return false;
         }

         if (Interlocked.CompareExchange(ref _remainingMatches, current - 1, current) == current)
         {
            return true;
         }
      }
   }
}
