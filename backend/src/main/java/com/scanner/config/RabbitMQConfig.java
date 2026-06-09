package com.scanner.config;

import org.springframework.amqp.core.Binding;
import org.springframework.amqp.core.BindingBuilder;
import org.springframework.amqp.core.DirectExchange;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.support.converter.Jackson2JsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RabbitMQConfig {

    public static final String SCAN_QUEUE = "file.scan.queue";
    public static final String SCAN_EXCHANGE = "file.scan.exchange";
    public static final String SCAN_ROUTING_KEY = "file.scan.routingKey";

    @Bean
    public Queue queue() {
        return new Queue(SCAN_QUEUE, true);
    }

    @Bean
    public DirectExchange exchange() {
        return new DirectExchange(SCAN_EXCHANGE);
    }

    @Bean
    public Binding binding(Queue queue, DirectExchange exchange) {
        return BindingBuilder.bind(queue).to(exchange).with(SCAN_ROUTING_KEY);
    }

    @Bean
    public MessageConverter jsonMessageConverter() {
        return new Jackson2JsonMessageConverter();
    }
}
