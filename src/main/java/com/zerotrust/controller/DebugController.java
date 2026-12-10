package com.zerotrust.controller;

import com.zerotrust.service.DataStorageService;
import com.zerotrust.model.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/debug")
public class DebugController {

    @Autowired
    private DataStorageService storageService;

    @GetMapping("/hash")
    public ResponseEntity<?> testHash(@RequestParam String password) {
        String hash = storageService.hashPassword(password);
        Map<String, Object> result = new HashMap<>();
        result.put("password", password);
        result.put("hash", hash);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/users")
    public ResponseEntity<?> listUsers() {
        List<User> users = storageService.loadUsers();
        List<Map<String, String>> info = new ArrayList<>();
        for (User u : users) {
            Map<String, String> m = new HashMap<>();
            m.put("username", u.getUsername());
            m.put("storedHash", u.getPasswordHash());
            m.put("computedHash_admin123", storageService.hashPassword("admin123"));
            m.put("match", String.valueOf(u.getPasswordHash().equals(storageService.hashPassword("admin123"))));
            info.add(m);
        }
        return ResponseEntity.ok(info);
    }
}
