<!--
SPDX-FileCopyrightText: 2026 Sentyron B.V.

SPDX-License-Identifier: MIT
SPDX-FileContributor: Frans van Dorsselaer
-->

# Design

When building a shared library, normally that library will have dependencies itself, usually
on the dynamic loader and on the C runtime library.

This freestanding sub-library implements all the parts necessary to link the XMSS library *without* depending
on any externals. This results in a shared (dynamically loaded) library that itself is fully
statically linked, i.e., it does not itself depend on anything.

Currently, this is implemented only for GCC and Clang.

GCC and Clang will themselves emit references to `memset`, `memcpy`, `memmove`, and `memcmp`, for example
to initialize structures. This means that our freestanding sub-library (which replaces the
normal C runtime) must implement them.

Modern compilers also have security features, such as stack protection guards and fatal exits. Our freestanding
sub-library must implement those as well.
