namespace Beskar.Permissions.EntityFrameworkCore.Stores;

internal interface IEfCoreOverrideRevisionTarget
{
   public string PermissionSetName { get; }

   public void NotifyExternalMutation();
}
