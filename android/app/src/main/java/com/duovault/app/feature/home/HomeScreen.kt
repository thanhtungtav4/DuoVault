package com.duovault.app.feature.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.duovault.app.R
import com.duovault.app.ui.theme.DuoVaultColors
import com.duovault.app.ui.theme.DuoVaultTheme

@Composable
fun HomeScreen(model: HomeViewModel = viewModel()) {
    val state by model.state.collectAsState()
    val locked = state == HomeViewModel.State.LOCKED

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DuoVaultColors.Background)
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = stringResource(R.string.home_title),
            color = DuoVaultColors.Text,
            fontSize = 30.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(if (locked) R.string.home_locked else R.string.home_unlocked),
            color = DuoVaultColors.TextSecondary,
            fontSize = 15.sp,
        )
        Spacer(Modifier.height(24.dp))
        Button(
            onClick = model::toggleLock,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = DuoVaultColors.Accent,
                contentColor = DuoVaultColors.OnAccent,
            ),
        ) {
            Text(
                text = stringResource(if (locked) R.string.home_unlock else R.string.home_lock),
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Preview
@Composable
private fun HomeScreenPreview() {
    DuoVaultTheme {
        HomeScreen(HomeViewModel())
    }
}
