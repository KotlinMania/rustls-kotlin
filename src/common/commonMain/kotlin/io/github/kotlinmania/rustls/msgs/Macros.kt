// port-lint: source msgs/macros.rs
package io.github.kotlinmania.rustls.msgs

private const val ENUM_BUILDER_TEMPLATE: String = "\$() * \$() * \$enumVis sealed class \$enumName { \$(\$() * \$enumVar), * \$(, \$(\$() * \$enumVarNd), *) ?, Unknown(\$uint) } class \$enumName { \$enumVis fun toArray(this) -> [u8; core.mem.sizeOf.<\$uint>()] { <\$uint>.from(this).toBeBytes() } \$enumVis fun asStr(this) -> Option<str> { when this { \$(\$enumName.\$enumVar -> Some(stringify(\$enumVar))), * \$(, \$(\$enumName.\$enumVarNd -> Some(stringify(\$enumVarNd))), *) ?, \$enumName.Unknown(unused) -> None, } } } class Codec<> forLoop \$enumName { fun encode(this, bytes: alloc.vec.Vec<u8>) { <\$uint>.from(* this).encode(bytes); } fun read(r: Reader<>) -> Result<Self, error.InvalidMessage> { when<\$uint>.read(r) { Ok(x) -> Ok(\$enumName.from(x)), Err(unused) -> Err(error.InvalidMessage.MissingData(stringify(\$enumName))), } } } class From<\$uint> forLoop \$enumName { fun from(x: \$uint) -> Self { when x { \$(\$enumVal -> \$enumName.\$enumVar), * \$(, \$(\$enumValNd -> \$enumName.\$enumVarNd), *) ?, x -> \$enumName.Unknown(x), } } } class From<\$enumName> forLoop \$uint { fun from(value: \$enumName) -> Self { when value { \$(\$enumName.\$enumVar -> \$enumVal), * \$(, \$(\$enumName.\$enumVarNd -> \$enumValNd), *) ?, \$enumName.Unknown(x) -> x } } } class core.fmt.Debug forLoop \$enumName { fun fmt(this, f: core.fmt.Formatter<>) -> core.fmt.Result { when this { \$(\$enumName.\$enumVar -> f.writeStr(stringify(\$enumVar)),) * unused -> write(f, \"{}(0x{:x?})\", stringify(\$enumName), <\$uint>.from(* this)), } } }"

private const val EXTENSION_STRUCT_TEMPLATE: String = "\$() * \$structVis class \$structName \$(<\$structLt>) * { \$(\$() * \$itemVis \$itemSlot: Option<\$itemTy>,) + \$(\$(\$() * \$metaVis \$metaSlot: \$metaTy,) +) * } class<> \$structName \$(<\$structLt>) * { fun readOne(this, r: Reader<>, var unknown: class FnMut(ExtensionType) -> Result<Unit, InvalidMessage>,) -> Result<ExtensionType, InvalidMessage> { val typ = ExtensionType.read(r) ?; val len = usize.from(u16.read(r) ?); val var extBody = r.sub(len) ?; when this.readExtensionBody(typ, extBody) ? { trueVal -> extBody.expectEmpty(stringify(\$structName)) ?, falseVal -> unknown(typ) ?, }; Ok(typ) } fun readExtensionBody(this, typ: ExtensionType, r: Reader<>,) -> Result<bool, InvalidMessage> { when typ { \$(\$itemId -> Self.readOnce(r, \$itemId, this.\$itemSlot) ?,) * unused -> { r.rest(); ret Ok(falseVal); } } Ok(trueVal) } fun readOnce<T>(r: Reader<>, id: ExtensionType, out: Option<T>) -> Result<Unit, InvalidMessage> where T: Codec<>, { ifBranch val Some(unused) = out { ret Err(InvalidMessage.DuplicateExtension(u16.from(id))); } * out = Some(T.read(r) ?); Ok(()) } fun encodeOne(this, typ: ExtensionType, output: Vec<u8>,) { when typ { \$(\$itemId -> ifBranch val Some(item) = this.\$itemSlot { typ.encode(output); item.encode(LengthPrefixedBuffer.new(ListLength.U16, output).buf); },) * unused -> {}, } } public(crate) fun collectUsed(this) -> Vec<ExtensionType> { val var r = Vec.withCapacity(Self.AllExtensions.len()); \$(ifBranch val Some(unused) = this.\$itemSlot { r.push(\$itemId); }) * r } public(crate) fun cloneOne(this, source: Self, typ: ExtensionType,) { when typ { \$(\$itemId -> this.\$itemSlot = source.\$itemSlot.clone(),) * unused -> {}, } } public(crate) fun clear(this, typ: ExtensionType) { when typ { \$(\$itemId -> this.\$itemSlot = None,) * unused -> {}, } } public(crate) fun onlyContains(this, allowed: [ExtensionType]) -> bool { \$(ifBranch val Some(unused) = this.\$itemSlot { ifBranch allowed.contains(\$itemId) { ret falseVal; } }) * trueVal } public(crate) fun containsAny(this, exts: [ExtensionType]) -> bool { forLoop e input exts { ifBranch this.contains(* e) { ret trueVal; } } falseVal } fun contains(this, e: ExtensionType) -> bool { when e { \$(\$itemId -> this.\$itemSlot.isSome(),) * unused -> falseVal, } } const AllExtensions: [ExtensionType] = [\$(\$itemId,) *]; } class<> core.fmt.Debug forLoop \$structName \$(<\$structLt>) * { fun fmt(this, f: core.fmt.Formatter<>) -> core.fmt.Result { val var ds = f.debugStruct(stringify(\$structName)); \$(ifBranch val Some(ext) = this.\$itemSlot { ds.field(stringify(\$itemSlot), ext); }) * \$(\$(ds.field(stringify(\$metaSlot), this.\$metaSlot);) +) * ds.finishNonExhaustive() } }"

/**
 * A macro which defines an enum type.
 */

internal fun enumBuilder(comment: String = "", uint: String = "", metas: String = "", enumVis: String = "", enumName: String = "", enumMetas: String = "", enumVar: String = "", enumVal: String = "", enumMetasNd: String = "", enumVarNd: String = "", enumValNd: String = ""): String =
    if (comment.isEmpty() && metas.isEmpty() && enumMetas.isEmpty() && enumMetasNd.isEmpty()) {
        arrayOf("\$uint" to uint, "\$enumVis" to enumVis, "\$enumName" to enumName, "\$enumVar" to enumVar, "\$enumVal" to enumVal, "\$enumVarNd" to enumVarNd, "\$enumValNd" to enumValNd).fold(ENUM_BUILDER_TEMPLATE) { acc0, (k0, v0) -> acc0.replace(k0, v0) }
    } else {
        arrayOf("\$uint" to uint, "\$enumVis" to enumVis, "\$enumName" to enumName, "\$enumVar" to enumVar, "\$enumVal" to enumVal, "\$enumVarNd" to enumVarNd, "\$enumValNd" to enumValNd).fold(ENUM_BUILDER_TEMPLATE) { acc0, (k0, v0) -> acc0.replace(k0, v0) }
    }

/**
 * A macro which defines a structure containing TLS extensions
 *
 * The contents are defined by two blocks, which are merged to
 * give the struct's items.  The second block is optional.
 *
 * The first block defines the items read-into by decoding,
 * and used for encoding.
 *
 * The type of each item in the first block _must_ be an `Option`.
 * This records the presence of that extension.
 *
 * Each item in the first block is prefixed with a match arm,
 * which must match an `ExtensionType` variant.  This maps
 * the item to its extension type.
 *
 * Items in the second block are not encoded or decoded-to.
 * They therefore must have a reasonable `Default` value.
 *
 * All items must have a `Default`, `Debug` and `Clone`.
 */

internal fun extensionStruct(comment: String = "", structVis: String = "", structName: String = "", structLt: String = "", itemAttr: String = "", itemId: String = "", itemVis: String = "", itemSlot: String = "", itemTy: String = "", metaAttr: String = "", metaVis: String = "", metaSlot: String = "", metaTy: String = ""): String =
    if (comment.isEmpty() && itemAttr.isEmpty() && metaAttr.isEmpty()) {
        arrayOf("\$structVis" to structVis, "\$structName" to structName, "\$structLt" to structLt, "\$itemId" to itemId, "\$itemVis" to itemVis, "\$itemSlot" to itemSlot, "\$itemTy" to itemTy, "\$metaVis" to metaVis, "\$metaSlot" to metaSlot, "\$metaTy" to metaTy).fold(EXTENSION_STRUCT_TEMPLATE) { acc0, (k0, v0) -> acc0.replace(k0, v0) }
    } else {
        arrayOf("\$structVis" to structVis, "\$structName" to structName, "\$structLt" to structLt, "\$itemId" to itemId, "\$itemVis" to itemVis, "\$itemSlot" to itemSlot, "\$itemTy" to itemTy, "\$metaVis" to metaVis, "\$metaSlot" to metaSlot, "\$metaTy" to metaTy).fold(EXTENSION_STRUCT_TEMPLATE) { acc0, (k0, v0) -> acc0.replace(k0, v0) }
    }
