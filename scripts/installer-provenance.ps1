# Only the release plan chooses versions. This ledger identifies reviewed bytes
# that may be reused across setup revisions, independent of editable manifests.
function Assert-InstallerProvenance(
    [string]$SetupCommit,
    [ValidateSet('server','desktop','relay','linuxRelay')][string]$Component,
    [string]$Version, [string]$Commit, [string]$Hash
) {
    $revision = '\A(?:[a-f0-9]{40}|[a-f0-9]{64})\z'
    if ($SetupCommit -cnotmatch $revision -or $Commit -cnotmatch $revision -or
        $Version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+\z' -or $Hash -notmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid installer provenance.'
    }
    if ($Commit -ceq $SetupCommit) { return }
    $published = @{
        'server/0.1.72'    = 'af1d43780a000e8a7c6c4a2ac611957f23b904b3/6C373C277D8F15F19297AD135DD19235C42CB784EAF5126785C069FB507ECAFD'
        'desktop/0.1.48'   = 'af1d43780a000e8a7c6c4a2ac611957f23b904b3/A6708E3D6886C366F36F54401C418F138225BAF0043AFCBE0BECC4D32DA7126A'
        'relay/0.1.69'     = '8235bec06d23e3e92ebb280e65e73faf7ca18a39/56B055B82AD2CE7A87F30FF9B89B5933D5A265D23F46A20B1BE9BFC149395C17'
        'linuxRelay/0.1.69' = '8235bec06d23e3e92ebb280e65e73faf7ca18a39/E807B0D46235B33497E660CA1F703B60267D7916AF198896C80251303CA26BEB'
    }
    if ($published["$Component/$Version"] -cne "$Commit/$($Hash.ToUpperInvariant())") {
        throw "Unreviewed $Component $Version. Verify the published revision and SHA256 before reusing it."
    }
}
