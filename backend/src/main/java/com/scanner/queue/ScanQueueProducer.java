package com.scanner.queue;

import com.scanner.config.RabbitMQConfig;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class ScanQueueProducer {

    @Autowired
    private RabbitTemplate rabbitTemplate;

    public void queueScanTask(Long taskId) {
        rabbitTemplate.convertAndSend(
                RabbitMQConfig.SCAN_EXCHANGE,
                RabbitMQConfig.SCAN_ROUTING_KEY,
                taskId
        );
    }
}
