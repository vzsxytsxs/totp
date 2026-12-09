package app.authenticator

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import app.authenticator.core.AutoBackupFiles
import java.io.IOException
import java.time.LocalDate

/**
 * Writes the automatic backup into a folder the user picked with the system
 * folder chooser. The app has no storage permission: it can only reach that
 * one folder, through the access the user granted.
 */
object AutoBackup {
    const val ACCESS = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION

    /** Writes today's file (replacing an earlier one from today) and deletes the oldest backups. */
    fun write(context: Context, folder: Uri, contents: String, today: LocalDate = LocalDate.now()) {
        val resolver = context.contentResolver
        val folderId = DocumentsContract.getTreeDocumentId(folder)
        val existing = mutableMapOf<String, Uri>()
        val listing = try {
            resolver.query(
                DocumentsContract.buildChildDocumentsUriUsingTree(folder, folderId),
                arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
            )
        } catch (e: Exception) {
            null
        } ?: throw IOException(t("The backup folder cannot be opened. Choose it again in Settings."))
        listing.use { cursor ->
            while (cursor.moveToNext()) {
                val name = cursor.getString(1) ?: continue
                if (AutoBackupFiles.isName(name)) existing[name] = DocumentsContract.buildDocumentUriUsingTree(folder, cursor.getString(0))
            }
        }
        val name = AutoBackupFiles.name(today.toString())
        val target = existing[name]
            ?: DocumentsContract.createDocument(resolver, DocumentsContract.buildDocumentUriUsingTree(folder, folderId), "application/json", name)
            ?: throw IOException(t("Could not create the backup file."))
        resolver.openOutputStream(target, "wt")?.use { it.write(contents.toByteArray(Charsets.UTF_8)) }
            ?: throw IOException(t("Could not write the backup file."))
        for (old in AutoBackupFiles.expired(existing.keys + name)) {
            existing[old]?.let { runCatching { DocumentsContract.deleteDocument(resolver, it) } }
        }
    }

    /** "Documents/Backups" for a folder address, to show in Settings. */
    fun folderName(folder: String): String = runCatching {
        val id = DocumentsContract.getTreeDocumentId(Uri.parse(folder))
        id.substringAfter(':').ifEmpty { id }
    }.getOrDefault(folder)
}
