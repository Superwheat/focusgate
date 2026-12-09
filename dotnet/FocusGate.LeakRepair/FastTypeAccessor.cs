using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Reflection;
using System.Reflection.Emit;

namespace FocusGate.LeakRepair
{
    internal enum TypeKind : byte
    {
        Leaf = 0,
        PlainObject = 1,
        ObjectArray = 2,
        TypedRefArray = 3,
        StructArray = 4,
        Delegate = 5,
        ListLike = 6,
        DictionaryLike = 7,
        HashSetLike = 8,
        Hashtable = 9,
        ConcurrentDict = 10,
        EventHandlerList = 11,
    }

    internal sealed class RefCollector
    {
        public object[] Values = new object[64];
        public int[] FieldIndices = new int[64];
        public int Count;

        public void Clear()
        {
            if (Count > 0)
            {
                Array.Clear(Values, 0, Count);
                Count = 0;
            }
        }

        public void Add(object value, int fieldIdx)
        {
            if (value == null) return;
            int idx = Count;
            if (idx >= Values.Length)
            {
                int next = Values.Length * 2;
                Array.Resize(ref Values, next);
                Array.Resize(ref FieldIndices, next);
            }
            Values[idx] = value;
            FieldIndices[idx] = fieldIdx;
            Count = idx + 1;
        }
    }

    internal sealed class TypePlan
    {
        public TypeKind Kind;
        public Type ClrType;
        public int HitCount;
        public FieldInfo[] DirectRefFields;
        public FieldInfo[] StructFieldsWithRefs;
        public Action<object, RefCollector> FastReader;
        public Action<object, Action<object>, Func<object, bool>, Action<object, object>> TypedDictWalker;
        public Action<object, Action<object>> TypedSetWalker;
        public bool IsFrameworkType;
        public bool IsClosure;
        public bool IsUiCandidate;
        public bool IsWindowType;
        public bool IsTimerType;
        public bool IsObserverLike;
        public FieldInfo HelperOwnerField;
        public HashSet<FieldInfo> MutatedClosureFields;
    }

    internal sealed class FastTypeAccessor
    {
        private readonly Dictionary<Type, TypePlan> _plans = new Dictionary<Type, TypePlan>(1024);
        private readonly Dictionary<Type, bool> _hasRefsCache = new Dictionary<Type, bool>(512);
        private readonly Dictionary<Type, bool> _sterileCache = new Dictionary<Type, bool>(512);
        private readonly MethodInfo _collectorAdd = typeof(RefCollector).GetMethod(nameof(RefCollector.Add), BindingFlags.Public | BindingFlags.Instance);
        private static readonly MethodInfo _walkDictGen = typeof(FastTypeAccessor).GetMethod(nameof(WalkGenericDictionary), BindingFlags.NonPublic | BindingFlags.Static);
        private static readonly MethodInfo _walkConcDictGen = typeof(FastTypeAccessor).GetMethod(nameof(WalkGenericConcurrentDict), BindingFlags.NonPublic | BindingFlags.Static);
        private static readonly MethodInfo _walkHashSetGen = typeof(FastTypeAccessor).GetMethod(nameof(WalkGenericHashSet), BindingFlags.NonPublic | BindingFlags.Static);
        private readonly FrameworkEnvironment _env;

        public FastTypeAccessor(FrameworkEnvironment env)
        {
            _env = env;
        }

        public TypePlan GetPlan(Type t)
        {
            if (_plans.TryGetValue(t, out TypePlan plan))
                return plan;
            plan = BuildPlan(t);
            _plans[t] = plan;
            return plan;
        }

        public void Clear()
        {
            _plans.Clear();
            _hasRefsCache.Clear();
            _sterileCache.Clear();
        }

        private bool IsSterileType(Type t, HashSet<Type> visiting)
        {
            if (t == null) return true;
            if (IsAlwaysLeafType(t)) return true;
            if (t.IsArray) return IsLeafArrayType(t);
            if (t.IsValueType && !StructHasRefs(t)) return true;
            if (_sterileCache.TryGetValue(t, out bool cached)) return cached;
            if (!t.IsSealed || t.IsInterface || t == typeof(object)) return false;
            if (typeof(Delegate).IsAssignableFrom(t) || typeof(IEnumerable).IsAssignableFrom(t)) return false;
            if (_env.IsFrameworkNamespace(t) || _env.IsCompilerClosure(t) || _env.IsTimerType(t) || _env.IsWindowType(t) || _env.IsObserverOrSubscriberType(t))
                return false;
            if (_env.IsUiCandidateType(t, out _))
                return false;
            if (_env.EventHandlerListType != null && _env.EventHandlerListType.IsAssignableFrom(t))
                return false;

            if (!visiting.Add(t))
                return true;

            bool sterile = true;
            for (Type cur = t; cur != null && cur != typeof(object) && sterile; cur = cur.BaseType)
            {
                FieldInfo[] fields;
                try { fields = cur.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly); }
                catch { sterile = false; break; }
                for (int i = 0; i < fields.Length; i++)
                {
                    if (!IsSterileType(fields[i].FieldType, visiting))
                    {
                        sterile = false;
                        break;
                    }
                }
            }
            visiting.Remove(t);
            if (visiting.Count == 0)
                _sterileCache[t] = sterile;
            return sterile;
        }

        public bool StructHasRefs(Type t)
        {
            if (_hasRefsCache.TryGetValue(t, out bool cached))
                return cached;
            _hasRefsCache[t] = false;
            bool result = false;
            try
            {
                foreach (FieldInfo f in t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                {
                    Type ft = f.FieldType;
                    if (IsAlwaysLeafType(ft)) continue;
                    if (ft.IsArray && IsLeafArrayType(ft)) continue;
                    if (!ft.IsValueType || StructHasRefs(ft))
                    {
                        result = true;
                        break;
                    }
                }
            }
            catch { }
            _hasRefsCache[t] = result;
            return result;
        }

        public bool IsLeafArrayType(Type t)
        {
            if (t == null || !t.IsArray) return false;
            if (t.GetArrayRank() != 1) return true;
            Type et = t.GetElementType();
            if (et == null || IsAlwaysLeafType(et)) return true;
            if (et.IsValueType && !StructHasRefs(et)) return true;
            return false;
        }

        public bool IsLeafDeclaredFieldType(Type ft)
        {
            if (IsAlwaysLeafType(ft)) return true;
            if (ft.IsArray) return IsLeafArrayType(ft);
            if (ft.IsValueType) return !StructHasRefs(ft);
            if (ft.IsSealed && ft.IsGenericType)
            {
                Type gd = ft.GetGenericTypeDefinition();
                if (gd == typeof(List<>) || gd == typeof(HashSet<>))
                {
                    Type arg = ft.GetGenericArguments()[0];
                    if (IsLeafTypeArg(arg)) return true;
                }
                else if (gd == typeof(Dictionary<,>) || gd == typeof(ConcurrentDictionary<,>))
                {
                    Type[] args = ft.GetGenericArguments();
                    if (IsLeafTypeArg(args[0]) && IsLeafTypeArg(args[1])) return true;
                }
            }
            return false;
        }

        private bool IsLeafTypeArg(Type arg)
        {
            if (IsAlwaysLeafType(arg)) return true;
            if (arg.IsValueType && !StructHasRefs(arg)) return true;
            if (arg.IsArray && IsLeafArrayType(arg)) return true;
            return false;
        }

        public static bool IsAlwaysLeafType(Type t)
        {
            if (t == null) return true;
            if (t.IsPrimitive || t.IsEnum || t.IsPointer || t.IsByRef || t == typeof(string) || t == typeof(IntPtr) || t == typeof(UIntPtr) || t == typeof(decimal) || t == typeof(DateTime) || t == typeof(TimeSpan) || t == typeof(Guid))
                return true;
            if (typeof(MemberInfo).IsAssignableFrom(t) || typeof(Assembly).IsAssignableFrom(t) || typeof(Module).IsAssignableFrom(t))
                return true;
            string fn = t.FullName ?? "";
            if (fn.StartsWith("System.WeakReference", StringComparison.Ordinal)
                || fn.StartsWith("System.Runtime.CompilerServices.ConditionalWeakTable", StringComparison.Ordinal)
                || fn.StartsWith("System.Runtime.InteropServices.GCHandle", StringComparison.Ordinal)
                || fn.StartsWith("System.Runtime.DependentHandle", StringComparison.Ordinal)
                || fn.StartsWith("System.Threading.Thread", StringComparison.Ordinal)
                || fn.StartsWith("System.Reflection.", StringComparison.Ordinal)
                || fn.StartsWith("Avalonia.Utilities.WeakHashList", StringComparison.Ordinal))
                return true;
            return false;
        }

        private TypePlan BuildPlan(Type t)
        {
            var plan = new TypePlan
            {
                IsFrameworkType = _env.IsFrameworkNamespace(t),
                IsClosure = _env.IsCompilerClosure(t),
                IsWindowType = _env.IsWindowType(t),
                IsTimerType = _env.IsTimerType(t),
                IsObserverLike = _env.IsObserverOrSubscriberType(t),
            };
            plan.IsUiCandidate = _env.IsUiCandidateType(t, out FieldInfo helperOwner);
            plan.HelperOwnerField = helperOwner;

            if (plan.IsClosure)
                plan.MutatedClosureFields = FindMutatedFieldsInClosure(t);

            if (IsAlwaysLeafType(t) || (t.IsSealed && !t.IsArray && !t.IsValueType && IsSterileType(t, new HashSet<Type>())))
            {
                plan.Kind = TypeKind.Leaf;
                return plan;
            }

            if (typeof(Delegate).IsAssignableFrom(t))
            {
                plan.Kind = TypeKind.Delegate;
                return plan;
            }

            if (_env.EventHandlerListType != null && _env.EventHandlerListType.IsAssignableFrom(t))
            {
                plan.Kind = TypeKind.EventHandlerList;
                return plan;
            }

            if (t.IsArray)
            {
                Type et = t.GetElementType();
                if (t.GetArrayRank() != 1 || et == null || IsAlwaysLeafType(et))
                {
                    plan.Kind = TypeKind.Leaf;
                }
                else if (et == typeof(object))
                {
                    plan.Kind = TypeKind.ObjectArray;
                }
                else if (!et.IsValueType)
                {
                    plan.Kind = TypeKind.TypedRefArray;
                }
                else if (StructHasRefs(et))
                {
                    plan.Kind = TypeKind.StructArray;
                }
                else
                {
                    plan.Kind = TypeKind.Leaf;
                }
                return plan;
            }

            if (t == typeof(Hashtable))
            {
                plan.Kind = TypeKind.Hashtable;
                return plan;
            }

            if (t.IsGenericType)
            {
                Type gd = t.GetGenericTypeDefinition();
                if (gd == typeof(List<>))
                {
                    Type elem = t.GetGenericArguments()[0];
                    plan.Kind = IsLeafTypeArg(elem) ? TypeKind.Leaf : TypeKind.ListLike;
                    return plan;
                }
                if (gd == typeof(Dictionary<,>))
                {
                    Type[] args = t.GetGenericArguments();
                    if (IsLeafTypeArg(args[0]) && IsLeafTypeArg(args[1]))
                    {
                        plan.Kind = TypeKind.Leaf;
                        return plan;
                    }
                    plan.Kind = TypeKind.DictionaryLike;
                    plan.TypedDictWalker = BuildTypedDictWalker(_walkDictGen, args[0], args[1]);
                    return plan;
                }
                if (gd == typeof(HashSet<>))
                {
                    Type elem = t.GetGenericArguments()[0];
                    if (IsLeafTypeArg(elem))
                    {
                        plan.Kind = TypeKind.Leaf;
                        return plan;
                    }
                    plan.Kind = TypeKind.HashSetLike;
                    plan.TypedSetWalker = BuildTypedSetWalker(_walkHashSetGen, elem);
                    return plan;
                }
                if (gd == typeof(ConcurrentDictionary<,>))
                {
                    Type[] args = t.GetGenericArguments();
                    if (IsLeafTypeArg(args[0]) && IsLeafTypeArg(args[1]))
                    {
                        plan.Kind = TypeKind.Leaf;
                        return plan;
                    }
                    plan.Kind = TypeKind.ConcurrentDict;
                    plan.TypedDictWalker = BuildTypedDictWalker(_walkConcDictGen, args[0], args[1]);
                    return plan;
                }
            }

            var direct = new List<FieldInfo>(8);
            var structs = new List<FieldInfo>(4);
            for (Type cur = t; cur != null && cur != typeof(object); cur = cur.BaseType)
            {
                FieldInfo[] declared;
                try { declared = cur.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly); }
                catch { continue; }
                for (int i = 0; i < declared.Length; i++)
                {
                    FieldInfo f = declared[i];
                    Type ft = f.FieldType;
                    if (IsLeafDeclaredFieldType(ft)) continue;
                    if (ft.IsValueType)
                    {
                        if (StructHasRefs(ft))
                            structs.Add(f);
                    }
                    else
                    {
                        direct.Add(f);
                    }
                }
            }

            if (direct.Count == 0 && structs.Count == 0)
            {
                plan.Kind = TypeKind.Leaf;
                return plan;
            }

            plan.Kind = TypeKind.PlainObject;
            plan.ClrType = t;
            plan.DirectRefFields = direct.ToArray();
            plan.StructFieldsWithRefs = structs.ToArray();
            return plan;
        }

        private static HashSet<FieldInfo> FindMutatedFieldsInClosure(Type closureType)
        {
            HashSet<FieldInfo> mutated = null;
            try
            {
                MethodInfo[] methods = closureType.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
                Type[] typeArgs = closureType.IsGenericType ? closureType.GetGenericArguments() : Type.EmptyTypes;
                for (int mi = 0; mi < methods.Length; mi++)
                {
                    MethodInfo m = methods[mi];
                    MethodBody body = null;
                    try { body = m.GetMethodBody(); } catch { continue; }
                    if (body == null) continue;
                    byte[] il = body.GetILAsByteArray();
                    if (il == null || il.Length < 5) continue;
                    Type[] methodArgs = m.IsGenericMethod ? m.GetGenericArguments() : Type.EmptyTypes;
                    for (int i = 0; i < il.Length - 4; i++)
                    {
                        byte op = il[i];
                        if (op == 0x7D) // stfld
                        {
                            int tok = BitConverter.ToInt32(il, i + 1);
                            try
                            {
                                FieldInfo fi = closureType.Module.ResolveField(tok, typeArgs, methodArgs);
                                if (fi != null && fi.DeclaringType == closureType)
                                {
                                    if (mutated == null) mutated = new HashSet<FieldInfo>();
                                    mutated.Add(fi);
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
            return mutated;
        }

        private static Action<object, Action<object>, Func<object, bool>, Action<object, object>> BuildTypedDictWalker(MethodInfo genMethod, Type k, Type v)
        {
            if (genMethod == null || k.IsPointer || v.IsPointer) return null;
            try
            {
                MethodInfo closed = genMethod.MakeGenericMethod(k, v);
                return (Action<object, Action<object>, Func<object, bool>, Action<object, object>>)Delegate.CreateDelegate(
                    typeof(Action<object, Action<object>, Func<object, bool>, Action<object, object>>), closed);
            }
            catch { return null; }
        }

        private static Action<object, Action<object>> BuildTypedSetWalker(MethodInfo genMethod, Type elem)
        {
            if (genMethod == null || elem.IsPointer) return null;
            try
            {
                MethodInfo closed = genMethod.MakeGenericMethod(elem);
                return (Action<object, Action<object>>)Delegate.CreateDelegate(typeof(Action<object, Action<object>>), closed);
            }
            catch { return null; }
        }

        private static void WalkGenericDictionary<K, V>(object dictObj, Action<object> enqueue, Func<object, bool> isSpecial, Action<object, object> onSpecial)
        {
            var dict = (Dictionary<K, V>)dictObj;
            bool kRef = !typeof(K).IsValueType;
            bool vRef = !typeof(V).IsValueType;
            int count = 0;
            try
            {
                foreach (KeyValuePair<K, V> kv in dict)
                {
                    if (++count > 500_000) break;
                    if (kRef && vRef)
                    {
                        object kObj = kv.Key;
                        object vObj = kv.Value;
                        if ((kObj != null && isSpecial(kObj)) || (vObj != null && isSpecial(vObj)))
                        {
                            onSpecial(kObj, vObj);
                        }
                        else
                        {
                            if (kObj != null) enqueue(kObj);
                            if (vObj != null) enqueue(vObj);
                        }
                    }
                    else if (vRef)
                    {
                        object vObj = kv.Value;
                        if (vObj == null) continue;
                        if (isSpecial(vObj))
                            onSpecial((object)kv.Key, vObj);
                        else
                            enqueue(vObj);
                    }
                    else if (kRef)
                    {
                        object kObj = kv.Key;
                        if (kObj == null) continue;
                        if (isSpecial(kObj))
                            onSpecial(kObj, null);
                        else
                            enqueue(kObj);
                    }
                }
            }
            catch { }
        }

        private static void WalkGenericConcurrentDict<K, V>(object dictObj, Action<object> enqueue, Func<object, bool> isSpecial, Action<object, object> onSpecial)
        {
            var dict = (ConcurrentDictionary<K, V>)dictObj;
            bool kRef = !typeof(K).IsValueType;
            bool vRef = !typeof(V).IsValueType;
            int count = 0;
            try
            {
                foreach (KeyValuePair<K, V> kv in dict)
                {
                    if (++count > 500_000) break;
                    if (kRef && vRef)
                    {
                        object kObj = kv.Key;
                        object vObj = kv.Value;
                        if ((kObj != null && isSpecial(kObj)) || (vObj != null && isSpecial(vObj)))
                        {
                            onSpecial(kObj, vObj);
                        }
                        else
                        {
                            if (kObj != null) enqueue(kObj);
                            if (vObj != null) enqueue(vObj);
                        }
                    }
                    else if (vRef)
                    {
                        object vObj = kv.Value;
                        if (vObj == null) continue;
                        if (isSpecial(vObj))
                            onSpecial((object)kv.Key, vObj);
                        else
                            enqueue(vObj);
                    }
                    else if (kRef)
                    {
                        object kObj = kv.Key;
                        if (kObj == null) continue;
                        if (isSpecial(kObj))
                            onSpecial(kObj, null);
                        else
                            enqueue(kObj);
                    }
                }
            }
            catch { }
        }

        private static void WalkGenericHashSet<T>(object setObj, Action<object> onItem)
        {
            var set = (HashSet<T>)setObj;
            if (typeof(T).IsValueType) return;
            int count = 0;
            try
            {
                foreach (T item in set)
                {
                    if (++count > 500_000) break;
                    if (item != null) onItem(item);
                }
            }
            catch { }
        }

        private Action<object, RefCollector> TryCompileReader(Type t, FieldInfo[] direct, FieldInfo[] structs)
        {
            if (t.IsValueType || t.ContainsGenericParameters)
                return null;

            try
            {
                var dm = new DynamicMethod(
                    "FgtRead_" + t.Name,
                    typeof(void),
                    new[] { typeof(object), typeof(RefCollector) },
                    typeof(FastTypeAccessor).Module,
                    skipVisibility: true);

                ILGenerator il = dm.GetILGenerator();
                LocalBuilder typed = il.DeclareLocal(t);
                il.Emit(OpCodes.Ldarg_0);
                il.Emit(OpCodes.Castclass, t);
                il.Emit(OpCodes.Stloc, typed);

                for (int i = 0; i < direct.Length; i++)
                {
                    il.Emit(OpCodes.Ldarg_1);
                    il.Emit(OpCodes.Ldloc, typed);
                    il.Emit(OpCodes.Ldfld, direct[i]);
                    il.Emit(OpCodes.Ldc_I4, i);
                    il.Emit(OpCodes.Callvirt, _collectorAdd);
                }

                for (int s = 0; s < structs.Length; s++)
                {
                    EmitStructFields(il, typed, structs[s], -(s + 1), 0);
                }

                il.Emit(OpCodes.Ret);
                return (Action<object, RefCollector>)dm.CreateDelegate(typeof(Action<object, RefCollector>));
            }
            catch
            {
                return null;
            }
        }

        private void EmitStructFields(ILGenerator il, LocalBuilder rootObj, FieldInfo rootStructField, int encodedIdx, int depth)
        {
            if (depth > 4) return;
            EmitNestedStruct(il, () =>
            {
                il.Emit(OpCodes.Ldloc, rootObj);
                il.Emit(OpCodes.Ldflda, rootStructField);
            }, rootStructField.FieldType, encodedIdx, depth);
        }

        private void EmitNestedStruct(ILGenerator il, Action emitAddr, Type structType, int encodedIdx, int depth)
        {
            if (depth > 4) return;
            FieldInfo[] fields = structType.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
            for (int i = 0; i < fields.Length; i++)
            {
                FieldInfo f = fields[i];
                Type ft = f.FieldType;
                if (IsLeafDeclaredFieldType(ft)) continue;
                if (!ft.IsValueType)
                {
                    il.Emit(OpCodes.Ldarg_1);
                    emitAddr();
                    il.Emit(OpCodes.Ldfld, f);
                    il.Emit(OpCodes.Ldc_I4, encodedIdx);
                    il.Emit(OpCodes.Callvirt, _collectorAdd);
                }
                else if (StructHasRefs(ft))
                {
                    FieldInfo captured = f;
                    EmitNestedStruct(il, () =>
                    {
                        emitAddr();
                        il.Emit(OpCodes.Ldflda, captured);
                    }, ft, encodedIdx, depth + 1);
                }
            }
        }

        public void ReadPlainObject(object obj, TypePlan plan, RefCollector sink)
        {
            sink.Clear();
            int hits = ++plan.HitCount;
            if (hits == 16 && plan.FastReader == null && plan.ClrType != null)
            {
                plan.FastReader = TryCompileReader(plan.ClrType, plan.DirectRefFields, plan.StructFieldsWithRefs);
            }
            if (plan.FastReader != null)
            {
                try
                {
                    plan.FastReader(obj, sink);
                    return;
                }
                catch { sink.Clear(); }
            }

            if (plan.DirectRefFields != null)
            {
                for (int i = 0; i < plan.DirectRefFields.Length; i++)
                {
                    try
                    {
                        object v = plan.DirectRefFields[i].GetValue(obj);
                        if (v != null) sink.Add(v, i);
                    }
                    catch { }
                }
            }

            if (plan.StructFieldsWithRefs != null)
            {
                for (int s = 0; s < plan.StructFieldsWithRefs.Length; s++)
                {
                    try
                    {
                        object boxed = plan.StructFieldsWithRefs[s].GetValue(obj);
                        if (boxed != null)
                            ReadBoxedStruct(boxed, -(s + 1), sink, 0);
                    }
                    catch { }
                }
            }
        }

        public void ReadBoxedStruct(object boxed, int encodedIdx, RefCollector sink, int depth)
        {
            if (boxed == null || depth > 4) return;
            Type st = boxed.GetType();
            FieldInfo[] fields;
            try { fields = st.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic); }
            catch { return; }
            for (int i = 0; i < fields.Length; i++)
            {
                FieldInfo f = fields[i];
                Type ft = f.FieldType;
                if (IsLeafDeclaredFieldType(ft)) continue;
                try
                {
                    object v = f.GetValue(boxed);
                    if (v == null) continue;
                    if (!ft.IsValueType)
                        sink.Add(v, encodedIdx);
                    else if (StructHasRefs(ft))
                        ReadBoxedStruct(v, encodedIdx, sink, depth + 1);
                }
                catch { }
            }
        }
    }
}
