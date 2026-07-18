#if !NET5_0_OR_GREATER
using System.ComponentModel;

// workaround class for records and "init" keyword
namespace System.Runtime.CompilerServices;

[EditorBrowsable(EditorBrowsableState.Never)]
internal class IsExternalInit { }
#endif