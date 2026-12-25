using BenchmarkDotNet.Attributes;
using Beskar.Permissions;
using Beskar.Permissions.Contracts.Models;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// Allocation and latency benchmarks comparing <c>Beskar.Permissions</c> compile-time 128-bit and 512-bit
/// bitmask authorization against a standard <see cref="HashSet{T}"/> scope lookup baseline.
/// </summary>
[MemoryDiagnoser]
public class PermissionBenchmarks
{
   private PermissionPolicyEngine<BenchmarkPermissionMask> _engine128 = null!;
   private PermissionPolicyEngine<BenchmarkPermission512Mask> _engine512 = null!;
   private PermissionEvaluationRequest<BenchmarkPermissionMask> _request128;
   private PermissionEvaluationRequest<BenchmarkPermission512Mask> _request512;
   private HashSet<string> _baselineScopeSet = null!;
   private string[] _requiredBaselineScopes = null!;

   /// <summary>Initializes policy engines and pre-built evaluation requests.</summary>
   [GlobalSetup]
   public void Setup()
   {
      _engine128 = new PermissionPolicyEngine<BenchmarkPermissionMask>(BenchmarkPermissionCatalog.Instance);
      _request128 = new PermissionEvaluationRequest<BenchmarkPermissionMask>
      {
         IsAuthenticated = true,
         SubjectId = "user-1",
         TenantId = "tenant-1",
         TargetTenantId = "tenant-1",
         GrantedMask = BenchmarkPermissionMask.RoleOperator,
         ExplicitDenyMask = BenchmarkPermissionMask.OrdersDelete,
         HasScopeAttenuation = true,
         ScopeAttenuationMask = BenchmarkPermissionMask.WildcardOrders | BenchmarkPermission.BillingRead,
         RequiredMask = BenchmarkPermissionMask.OrdersRead | BenchmarkPermission.OrdersWrite,
         ExpandImplications = true
      };

      _engine512 = new PermissionPolicyEngine<BenchmarkPermission512Mask>(BenchmarkPermission512Catalog.Instance);
      _request512 = new PermissionEvaluationRequest<BenchmarkPermission512Mask>
      {
         IsAuthenticated = true,
         SubjectId = "user-1",
         TenantId = "tenant-1",
         TargetTenantId = "tenant-1",
         GrantedMask = BenchmarkPermission512Mask.RolePlatformOperator,
         RequiredMask = BenchmarkPermission512Mask.CoreRead | BenchmarkPermission512Mask.GovernanceAttest,
         ExpandImplications = true
      };

      _baselineScopeSet = new HashSet<string>(StringComparer.Ordinal)
      {
         "orders:read", "orders:write", "billing:read", "webhooks:manage"
      };
      _requiredBaselineScopes = ["orders:read", "orders:write"];

      if (!BaselineHashSetScopesCheck()
         || !PermissionMask128HasAll()
         || !PermissionMask512HasAll()
         || !PermissionPolicyEngineEvaluate128()
         || !PermissionPolicyEngineEvaluate512())
      {
         throw new InvalidOperationException("Permission benchmark setup sanity check failed.");
      }
   }

   /// <summary>Baseline HashSet string scope lookup comparison.</summary>
   [Benchmark(Baseline = true)]
   public bool BaselineHashSetScopesCheck()
   {
      for (var i = 0; i < _requiredBaselineScopes.Length; i++)
      {
         if (!_baselineScopeSet.Contains(_requiredBaselineScopes[i]))
         {
            return false;
         }
      }

      return true;
   }

   /// <summary>O(1) 128-bit Flags128 direct mask HasAll check.</summary>
   [Benchmark]
   public bool PermissionMask128HasAll()
      => BenchmarkPermissionMask.RoleOperator.HasAll(BenchmarkPermissionMask.OrdersRead | BenchmarkPermission.OrdersWrite);

   /// <summary>O(1) 512-bit low/high Flags256 direct mask HasAll check across both halves.</summary>
   [Benchmark]
   public bool PermissionMask512HasAll()
      => BenchmarkPermission512Mask.RolePlatformOperator.HasAll(BenchmarkPermission512Mask.CoreRead | BenchmarkPermission512Mask.GovernanceAttest);

   /// <summary>Full 128-bit PermissionPolicyEngine evaluation with explicit deny, scope attenuation, implications, and tenant check.</summary>
   [Benchmark]
   public bool PermissionPolicyEngineEvaluate128()
      => _engine128.Evaluate(in _request128).IsAllowed;

   /// <summary>Full 512-bit PermissionPolicyEngine evaluation with cross-half implication expansion and tenant check.</summary>
   [Benchmark]
   public bool PermissionPolicyEngineEvaluate512()
      => _engine512.Evaluate(in _request512).IsAllowed;
}
