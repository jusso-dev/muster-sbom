-- GitHub (github.com + GitHub Enterprise Server) as a second source provider next to Azure DevOps.
-- azure_devops_orgs is kept as the table name for compatibility; it now holds any source connection.
ALTER TABLE azure_devops_orgs ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT 'AzureDevOps';
ALTER TABLE azure_devops_orgs DROP CONSTRAINT IF EXISTS azure_devops_orgs_provider_check;
ALTER TABLE azure_devops_orgs ADD CONSTRAINT azure_devops_orgs_provider_check CHECK (provider IN ('AzureDevOps', 'GitHub'));

-- Allow GitHub auth types alongside the Azure DevOps ones.
ALTER TABLE azure_devops_orgs DROP CONSTRAINT IF EXISTS azure_devops_orgs_auth_type_check;
ALTER TABLE azure_devops_orgs ADD CONSTRAINT azure_devops_orgs_auth_type_check
    CHECK (auth_type IN ('Pat', 'ServicePrincipal', 'WorkloadIdentity', 'GitHubApp'));
