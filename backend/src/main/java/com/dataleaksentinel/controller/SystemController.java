package com.dataleaksentinel.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/system")
public class SystemController {
    @GetMapping("/status")
    public Map<String,String> getSystemStatus(){
        return Map.of(
            "application", "DataLeak Sentinel", "status", "OPERATIONAL", "version", "1.0.0"
        );
    }
}
