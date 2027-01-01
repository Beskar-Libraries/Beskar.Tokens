using System.Runtime.CompilerServices;

namespace Beskar.Permissions.EntityFrameworkCore.Stores;

internal sealed class EfCorePermissionsFactoryCoordinator
{
   private static readonly ConditionalWeakTable<object, EfCorePermissionsFactoryCoordinator> Coordinators = [];

   private readonly SemaphoreSlim _groupOverrideGate = new(1, 1);
   private readonly Lock _targetsGate = new();
   private readonly List<WeakReference<IEfCoreOverrideRevisionTarget>> _revisionTargets = [];

   private EfCorePermissionsFactoryCoordinator()
   {
   }

   internal static EfCorePermissionsFactoryCoordinator ForFactory(object contextFactory)
      => Coordinators.GetValue(contextFactory, static _ => new EfCorePermissionsFactoryCoordinator());

   internal Task EnterGroupOverrideGateAsync(CancellationToken ct)
      => _groupOverrideGate.WaitAsync(ct);

   internal void ExitGroupOverrideGate()
      => _groupOverrideGate.Release();

   internal void RegisterRevisionTarget(IEfCoreOverrideRevisionTarget target)
   {
      lock (_targetsGate)
      {
         for (var i = _revisionTargets.Count - 1; i >= 0; i--)
         {
            if (!_revisionTargets[i].TryGetTarget(out var existing))
            {
               _revisionTargets.RemoveAt(i);
            }
            else if (ReferenceEquals(existing, target))
            {
               return;
            }
         }

         _revisionTargets.Add(new WeakReference<IEfCoreOverrideRevisionTarget>(target));
      }
   }

   internal void NotifyOverridesDeleted(HashSet<string>? permissionSets)
   {
      if (permissionSets is null || permissionSets.Count == 0)
      {
         return;
      }

      List<IEfCoreOverrideRevisionTarget>? live = null;

      lock (_targetsGate)
      {
         for (var i = _revisionTargets.Count - 1; i >= 0; i--)
         {
            if (!_revisionTargets[i].TryGetTarget(out var target))
            {
               _revisionTargets.RemoveAt(i);
               continue;
            }

            if (permissionSets.Contains(target.PermissionSetName))
            {
               live ??= new List<IEfCoreOverrideRevisionTarget>(2);
               live.Add(target);
            }
         }
      }

      if (live is not null)
      {
         for (var i = 0; i < live.Count; i++)
         {
            live[i].NotifyExternalMutation();
         }
      }
   }
}
