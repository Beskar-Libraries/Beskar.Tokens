using BenchmarkDotNet.Running;

namespace Beskar.Tokens.Benchmarks;

/// <summary>
/// Entry point for the <c>Beskar.Tokens</c> and <c>Beskar.Permissions</c> BenchmarkDotNet suite.
/// </summary>
public static class Program
{
   /// <summary>Executes configured benchmarks.</summary>
   public static void Main(string[] args)
   {
      BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
   }
}
