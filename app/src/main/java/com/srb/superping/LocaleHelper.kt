package com.srb.superping

import android.content.Context
import android.content.res.Configuration
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.edit
import androidx.core.os.LocaleListCompat
import java.util.Locale

data class SupportedLanguage(
    val tag: String,
    val displayName: String
)

object LocaleHelper {

    private const val PREFS_NAME = "srb_super_ping_prefs"
    private const val KEY_APP_LANGUAGE = "app_language"
    const val DEFAULT_LANGUAGE_TAG = "en"

    val supportedLanguages: List<SupportedLanguage> = listOf(
        SupportedLanguage("en", "English"),
        SupportedLanguage("fa", "فارسی (Persian)"),
        SupportedLanguage("ar", "العربية (Arabic)"),
        SupportedLanguage("es", "Español (Spanish)"),
        SupportedLanguage("fr", "Français (French)"),
        SupportedLanguage("de", "Deutsch (German)"),
        SupportedLanguage("pt", "Português (Portuguese)"),
        SupportedLanguage("ru", "Русский (Russian)"),
        SupportedLanguage("zh", "中文 (Chinese)"),
        SupportedLanguage("ja", "日本語 (Japanese)"),
        SupportedLanguage("ko", "한국어 (Korean)"),
        SupportedLanguage("tr", "Türkçe (Turkish)"),
        SupportedLanguage("hi", "हिन्दी (Hindi)"),
        SupportedLanguage("it", "Italiano (Italian)"),
        SupportedLanguage("id", "Bahasa Indonesia (Indonesian)")
    )

    fun getSavedLanguageTag(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_APP_LANGUAGE, null)?.takeIf { it.isNotBlank() }
            ?: DEFAULT_LANGUAGE_TAG
    }

    fun ensureDefaultAndApply(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_APP_LANGUAGE, null)
        val targetTag = if (saved.isNullOrBlank()) {
            prefs.edit { putString(KEY_APP_LANGUAGE, DEFAULT_LANGUAGE_TAG) }
            DEFAULT_LANGUAGE_TAG
        } else {
            saved
        }
        val current = AppCompatDelegate.getApplicationLocales()
        if (current.isEmpty || current.toLanguageTags() != targetTag) {
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(targetTag))
        }
    }

    fun setAppLanguage(context: Context, tag: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_APP_LANGUAGE, tag)
        }
        AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tag))
    }

    fun getDisplayName(tag: String): String {
        return supportedLanguages.firstOrNull { it.tag.equals(tag, ignoreCase = true) }?.displayName
            ?: "English"
    }

    fun localizedContext(context: Context): Context {
        val tag = getSavedLanguageTag(context)
        val locale = Locale.forLanguageTag(tag)
        val config = Configuration(context.resources.configuration).apply {
            setLocale(locale)
            setLayoutDirection(locale)
        }
        return context.createConfigurationContext(config)
    }
}
