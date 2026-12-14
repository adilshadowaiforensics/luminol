# PSScriptAnalyzer settings for LUMINOL's continuous integration: the security rules only. Any finding fails the
# check. The default rule set runs separately and is listed in the log without failing the check.
@{
  IncludeRules = @(
    'PSAvoidUsingPlainTextForPassword',
    'PSAvoidUsingConvertToSecureStringWithPlainText',
    'PSAvoidUsingUsernameAndPasswordParams',
    'PSUsePSCredentialType',
    'PSAvoidUsingInvokeExpression',
    'PSAvoidUsingComputerNameHardcoded',
    'PSAvoidUsingAllowUnencryptedAuthentication',
    'PSAvoidUsingBrokenHashAlgorithms'
  )
}
