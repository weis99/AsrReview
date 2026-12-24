@{
    # New-AsrEvent only builds an object, so -WhatIf would mean nothing there.
    ExcludeRules = @('PSUseShouldProcessForStateChangingFunctions')
}
