// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

// rustQuery finds use declarations, integer constants, let bindings (for
// variable tracking), kx_groups assignments and struct fields, calls, path
// references, macro invocations and string literals.
const rustQuery = `
(use_declaration) @use
(const_item name: (identifier) value: (_)) @const
(let_declaration pattern: (_) @pat value: (_) @val) @let
(assignment_expression
  left: (field_expression field: (field_identifier) @fname)
  right: (_) @fval) @fieldset
(field_initializer field: (field_identifier) @fname value: (_) @fval) @fieldset
(call_expression function: (_) arguments: (arguments)) @call
[(scoped_identifier) (identifier)] @path
(macro_invocation (token_tree) @macro)
[(string_literal) (raw_string_literal)] @str
(enum_variant name: (identifier) @vname) @variant
`

// goQuery finds imports, constants, calls, package selectors, tls/ssh config
// literals, assignments (for variable tracking) and string literals.
const goQuery = `
(import_spec) @import
(const_spec) @const
(call_expression function: (_) arguments: (argument_list)) @call
(selector_expression operand: (identifier) field: (field_identifier)) @ref
(composite_literal
  type: (qualified_type package: (package_identifier) @lpkg name: (type_identifier) @ltype)
  body: (literal_value) @body) @lit
(short_var_declaration left: (expression_list) @left right: (expression_list) @right) @assign
(assignment_statement left: (expression_list) @left right: (expression_list) @right) @assign
(var_spec name: (identifier) @left value: (expression_list) @right) @assign
[(interpreted_string_literal) (raw_string_literal)] @str
`

// javaQuery finds declarations and assignments (constants and simple string
// variables), method invocations (getInstance, initialize/init,
// ECNamedCurveTable.getParameterSpec) and object creations (parameter specs).
const javaQuery = `
(variable_declarator name: (identifier) @vname value: (_) @vvalue) @decl
(assignment_expression left: (identifier) @aname right: (_) @avalue) @assign
(method_invocation
  name: (identifier) @mname
  arguments: (argument_list) @args) @call
(object_creation_expression type: (_) @ctype arguments: (argument_list) @cargs) @new
`

// pythonQuery finds imports, simple assignments (constants, key lengths),
// function parameters (which shadow imports and constants), calls, attribute
// references, dictionaries (JOSE headers) and module-level functions (project
// wrapper candidates).
const pythonQuery = `
(import_statement) @import
(import_from_statement) @from
(assignment left: (identifier) @aname right: (_) @aval) @assign
[(parameters) (lambda_parameters)] @params
(call function: (_) arguments: (argument_list)) @call
(attribute) @attr
(dictionary) @dict
(module (function_definition) @def)
(module (decorated_definition definition: (function_definition) @def))
`
