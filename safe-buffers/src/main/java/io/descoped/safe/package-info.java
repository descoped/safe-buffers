/**
 * Secrets in guarded native memory: {@link io.descoped.safe.SecretMemory} holds {@link io.descoped.safe.Secret}s,
 * read and written only inside callbacks.
 *
 * <p>Nothing in this package is {@code null} unless marked {@code @Nullable}; Kotlin sees non-null types.
 */
@NullMarked
package io.descoped.safe;

import org.jspecify.annotations.NullMarked;
