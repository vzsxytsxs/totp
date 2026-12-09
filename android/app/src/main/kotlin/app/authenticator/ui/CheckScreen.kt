package app.authenticator.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.authenticator.core.Login
import app.authenticator.core.PasswordHealth
import app.authenticator.core.PasswordHealth.Issue
import app.authenticator.t

/** What is wrong with a password, in words. */
fun issueText(issue: Issue): String = when (issue) {
    Issue.REUSED -> t("Used for more than one login")
    Issue.SHORT -> t("Shorter than %d characters", PasswordHealth.MIN_LENGTH)
    Issue.COMMON -> t("Very common or easy to guess")
    Issue.SIMPLE -> t("Only one kind of character: make it longer or mix letters, digits and symbols")
    Issue.NAME -> t("Contains the user name or the name of the site")
}

/** Lists the saved passwords that are weak or used more than once. Everything is checked on the phone. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PasswordCheckScreen(logins: List<Login>, onOpen: (Login) -> Unit, onBack: () -> Unit) {
    val findings = remember(logins) { PasswordHealth.analyze(logins) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(t("Password check")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = t("Back")) } },
            )
        },
    ) { padding ->
        if (findings.isEmpty()) {
            Column(
                Modifier.padding(padding).fillMaxSize().padding(32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (logins.isEmpty()) {
                    Text(t("No passwords saved yet."), style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
                } else {
                    Icon(Icons.Default.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text(
                        t("No weak or reused passwords found."),
                        style = MaterialTheme.typography.titleMedium,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(top = 12.dp),
                    )
                    Text(
                        t("%d passwords checked on this phone.", logins.size),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
        } else {
            LazyColumn(Modifier.padding(padding).fillMaxSize()) {
                item {
                    Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                        Text(
                            t("%d of %d passwords need attention", findings.size, logins.size),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            t("Checked on this phone; nothing is sent anywhere. Tap a login to change its password."),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    HorizontalDivider()
                }
                items(findings, key = { it.login.id }) { finding ->
                    ListItem(
                        overlineContent = finding.login.username.takeIf { it.isNotEmpty() }?.let { name ->
                            @Composable { Text(name, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        },
                        headlineContent = { Text(finding.login.displayTitle, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        supportingContent = {
                            Column {
                                finding.issues.forEach { Text("• " + issueText(it), color = MaterialTheme.colorScheme.error) }
                            }
                        },
                        modifier = Modifier.clickable { onOpen(finding.login) },
                    )
                    HorizontalDivider()
                }
            }
        }
    }
}
