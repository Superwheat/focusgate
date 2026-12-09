using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace FocusGate.LeakRepair
{
    internal sealed class ReferenceEqualityComparerCompat : IEqualityComparer<object>
    {
        public static readonly ReferenceEqualityComparerCompat Instance = new ReferenceEqualityComparerCompat();

        private ReferenceEqualityComparerCompat() { }

        public new bool Equals(object x, object y) => ReferenceEquals(x, y);

        public int GetHashCode(object obj) => RuntimeHelpers.GetHashCode(obj);
    }
}
