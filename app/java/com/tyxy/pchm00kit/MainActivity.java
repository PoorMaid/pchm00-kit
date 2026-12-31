package com.tyxy.pchm00kit;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

public class MainActivity extends Activity {

    static {
        System.loadLibrary("pchm00kit");
    }

    private native String nativeProbe();

    private native String nativeTrigger(int rounds, int threads);

    private TextView logView;
    private final Handler ui = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        logView = (TextView) findViewById(R.id.log);
        findViewById(R.id.btn_probe).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runProbe();
            }
        });
        findViewById(R.id.btn_trigger).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTrigger();
            }
        });
    }

    private void runProbe() {
        logView.setText("");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeProbe();
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        logView.append(s);
                    }
                });
            }
        }, "probe").start();
    }

    private void runTrigger() {
        EditText inRounds = (EditText) findViewById(R.id.in_rounds);
        EditText inThreads = (EditText) findViewById(R.id.in_threads);
        int rounds = 20000;
        int threads = 2;
        try {
            rounds = Integer.parseInt(inRounds.getText().toString().trim());
        } catch (Exception ignored) {
        }
        try {
            threads = Integer.parseInt(inThreads.getText().toString().trim());
        } catch (Exception ignored) {
        }
        final int fr = rounds;
        final int ft = threads;
        logView.append("\n--- trigger rounds=" + fr + " threads=" + ft + " ---\n");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String s = nativeTrigger(fr, ft);
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        logView.append(s);
                    }
                });
            }
        }, "trigger").start();
    }
}
